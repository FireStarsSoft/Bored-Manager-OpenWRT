"""Synthetic tests: no VM/peer/live inventory; only test-owned children can receive signals."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import host_peer as h

spec = importlib.util.spec_from_file_location('host_peer_cli',pathlib.Path(__file__).with_name('host-peer.py'))
cli = importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
BOOT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'


def sha(body):return hashlib.sha256(body).hexdigest()


def put(path,body):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body);return h.file_record(path)


def fixture(directory):
    root = pathlib.Path(directory)/'bm-rig';build = root/'work/accel-ppp/build'
    original = b'original module';candidate = b'patched module'
    files = {}
    for name,body in ((h.MODULE,original),('accel-pppd/accel-pppd',b'peer'),('accel-cmd/accel-cmd',b'cli')):
        pin = put(build/name,body)
        files[name] = dict(kind='file',**{key:pin[key] for key in ('bytes','sha256','mode','uid','gid')})
    artifacts = {}
    out = pathlib.Path(directory)/'buildproof'
    for name,body in (('original',original),('control',original),('patched',candidate),('repeat',candidate)):
        pin = put(out/(name+'.so'),body);artifacts[name] = dict(path=pin['path'],bytes=pin['bytes'],sha256=pin['sha256'],elf={})
    original_source = put(out/'original.c',b'1 << bit');patched_source = put(out/'patched.c',b'1lu << bit')
    patch = put(out/'patch',b'one-line patch')
    proof = dict(peerInputs=dict(originalBuildRoot=str(build),moduleRelativePath=h.MODULE,files=files),
        binaries=artifacts,source=dict(originalSourcePath=original_source['path'],patchedSourcePath=patched_source['path'],
            originalPppoeSha256=original_source['sha256'],patchedPppoeSha256=patched_source['sha256']),
        patch=dict(file=patch['path'],sha256=patch['sha256']))
    profile = dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
        http='http://127.0.0.1:18080',rigRoot=str(root),identity=str(root/'key'),knownHosts=str(root/'known'))
    return root,profile,proof


class BuildTests(unittest.TestCase):
    def test_plan_rehashes_exact_artifacts_source_and_patch_without_live_calls(self):
        with tempfile.TemporaryDirectory() as d:
            _,profile,proof = fixture(d)
            with (mock.patch.object(h.peer_build,'validate_proof') as semantic,
                  mock.patch.object(h.peer_build,'patch_source',return_value=b'1lu << bit'),
                  mock.patch.object(h,'host_identity',side_effect=AssertionError('live access')),
                  mock.patch.object(h.vm_boot,'capture',side_effect=AssertionError('VM access'))):
                result = h.validate_build(proof,profile)
            semantic.assert_called_once_with(proof)
            self.assertEqual(result['candidateSha256'],sha(b'patched module'))

    def test_changed_artifact_source_patch_or_root_refused(self):
        for field in ('artifact','source','patch','root'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                _,profile,proof = fixture(d)
                if field=='artifact':pathlib.Path(proof['binaries']['patched']['path']).write_bytes(b'other')
                if field=='source':pathlib.Path(proof['source']['patchedSourcePath']).write_bytes(b'other')
                if field=='patch':pathlib.Path(proof['patch']['file']).write_bytes(b'other')
                if field=='root':proof['peerInputs']['originalBuildRoot']+='/other'
                with (mock.patch.object(h.peer_build,'validate_proof'),mock.patch.object(h.peer_build,'patch_source',return_value=b'1lu << bit'),
                      self.assertRaises(ValueError)):h.validate_build(proof,profile)

    def test_manifest_hash_extra_file_ownership_and_symlink_refused(self):
        for field in ('hash','extra','mode','symlink'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                root,_,proof = fixture(d);build=root/'work/accel-ppp/build'
                h.check_build_tree(proof,sha(b'original module'))
                if field=='hash':(build/'accel-cmd/accel-cmd').write_bytes(b'other')
                if field=='extra':(build/'extra').write_bytes(b'unexpected')
                if field=='mode':(build/'accel-cmd/accel-cmd').chmod(0o777)
                if field=='symlink':(build/'outside').symlink_to(pathlib.Path(d))
                with self.assertRaises(ValueError):h.check_build_tree(proof,sha(b'original module'))


class FileTests(unittest.TestCase):
    def test_atomic_exchange_preserves_inode_and_original_attributes(self):
        with tempfile.TemporaryDirectory() as d:
            directory=pathlib.Path(d);original=put(directory/'module',b'original');(directory/'module').chmod(0o640)
            original=h.file_record(directory/'module');candidate=put(directory/'artifact',b'candidate')
            staged=h.create_copy(candidate['path'],directory/'slot',original)
            self.assertEqual(staged['mode'],0o640)
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
            try:
                h.exchange_at(fd,'module','slot')
                self.assertTrue(h.same_object(h.file_record(directory/'module'),staged))
                self.assertTrue(h.same_object(h.file_record(directory/'slot'),original))
                h.exchange_at(fd,'module','slot')
                h.rename_noreplace(fd,'slot',directory/'retained')
                self.assertTrue(h.same_object(h.file_record(directory/'module'),original))
                self.assertTrue(h.same_object(h.file_record(directory/'retained'),staged))
            finally:os.close(fd)

    def test_noreplace_retains_foreign_destination_and_source(self):
        with tempfile.TemporaryDirectory() as d:
            directory=pathlib.Path(d);put(directory/'slot',b'owned');put(directory/'kept',b'foreign')
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with self.assertRaises(FileExistsError):h.rename_noreplace(fd,'slot',directory/'kept')
            finally:os.close(fd)
            self.assertEqual((directory/'kept').read_bytes(),b'foreign');self.assertEqual((directory/'slot').read_bytes(),b'owned')

    def test_copy_bounds_redirects_and_existing_destination(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d);pin=put(path/'source',b'abcd');put(path/'exists',b'foreign')
            with self.assertRaises(FileExistsError):h.create_copy(path/'source',path/'exists',pin)
            with mock.patch.object(h,'MAX_MODULE',3),self.assertRaises(ValueError):h.create_copy(path/'source',path/'new',pin)
            (path/'link').symlink_to(path/'source')
            with self.assertRaises(ValueError):h.file_record(path/'link')


CONFIG_BODY = b'[core]\nthread-count=4\n[ppp]\nverbose=0\nlcp-echo-interval=30\nlcp-echo-failure=3\n[cli]\ntcp=127.0.0.1:2001\n'


class UnitCacheTests(unittest.TestCase):
    def test_builder_preserves_every_other_byte_including_comments_and_line_endings(self):
        for newline in (b'\n',b'\r\n'):
            body=CONFIG_BODY.replace(b'\n',newline)+b'# unit-cache=999 is only a comment'+newline
            candidate,plan=h.unit_cache_config(body)
            self.assertEqual(candidate,body.replace(b'[ppp]'+newline,b'[ppp]'+newline+b'unit-cache=500'+newline,1))
            self.assertEqual(plan['originalSha256'],sha(body));self.assertEqual(plan['candidateSha256'],sha(candidate))
            self.assertEqual(plan['candidateBytes']-plan['originalBytes'],len(b'unit-cache=500'+newline))
            self.assertFalse(plan['moduleChanged']);self.assertEqual(plan['threadCount'],4)
            self.assertEqual(plan['lcpEchoInterval'],30);self.assertEqual(plan['lcpEchoFailure'],3)

    def test_builder_refuses_unknown_tuning_duplicates_indirection_malformed_and_caps(self):
        mutations=[b'',b'x'*(h.MAX_CONFIG+1),CONFIG_BODY+b'\x00',CONFIG_BODY+b'\xff',
            CONFIG_BODY.replace(b'thread-count=4',b'thread-count=8'),
            CONFIG_BODY.replace(b'lcp-echo-interval=30',b'lcp-echo-interval=1'),
            CONFIG_BODY.replace(b'lcp-echo-failure=3',b'lcp-echo-failure=5'),
            CONFIG_BODY.replace(b'[ppp]',b'[other]'),CONFIG_BODY+b'[ppp]\n',
            CONFIG_BODY.replace(b'[ppp]',b'[ppp] # ambiguous'),
            CONFIG_BODY.replace(b'[ppp]\n',b'[ppp]\nunit-cache=0\n'),
            CONFIG_BODY.replace(b'[ppp]\n',b'[ppp]\nlcp-echo-timeout=0\n'),
            CONFIG_BODY.replace(b'thread-count=4',b'thread-count=4\nthread-count=4'),
            CONFIG_BODY+b'include=/foreign/config\n',CONFIG_BODY+b'$include /foreign\n']
        for body in mutations:
            with self.subTest(body=body[:128]),self.assertRaises(ValueError):h.unit_cache_config(body)

    @contextlib.contextmanager
    def staged(self,d,*,cold=False):
        root,profile,build=fixture(d);config_path=root/'work/accel-ppp.conf'
        put(config_path,CONFIG_BODY);config_path.chmod(0o640);original=h.file_record(config_path)
        _,plan=h.unit_cache_config(CONFIG_BODY);module=h.file_record(root/'work/accel-ppp/build'/h.MODULE)
        backup=put(root/'recovery/config',b'guest backup');image=put(root/'recovery/image',b'saved image')
        peer=dict(pid=55,start='123',bootId=BOOT,argv=['owned','-c',str(config_path)])
        capture=mock.Mock();capture.identity.return_value=peer
        capture.identity_source.exe=root/'work/accel-ppp/build/accel-pppd/accel-pppd'
        capture.cli=root/'work/accel-ppp/build/accel-cmd/accel-cmd'
        prepared=dict(case=h.trial_case(h.CONFIG_TRIAL,'recovery-prerequisites'),trialMode=h.CONFIG_TRIAL,
            complete=True,consoleVerified=True,buildProof={'sha256':'b'*64},hostIdentity={},vmIdentity={},
            guestBootId=BOOT,peerIdentity=peer,mappedModule=dict(file=module),
            configTrial=dict(plan=plan,original=original),
            configBackup=h.bounded_hash(backup['path'],h.MAX_FILE),stoppedImageBackup=h.bounded_hash(image['path'],h.MAX_IMAGE))
        report=dict(case=h.trial_case(h.CONFIG_TRIAL),phase='trial',trialMode=h.CONFIG_TRIAL,unitCachePlan=plan,
            toolHashes={},inputs=dict(profile={'sha256':'p'*64}),coldCycles=1 if cold else 0)
        vm=mock.Mock();journal=pathlib.Path(d)/'evidence/result.json';journal.parent.mkdir()
        save=lambda:h.save_report(journal,report)
        with (mock.patch.object(h,'host_identity',return_value={}),mock.patch.object(h.vm_boot,'capture',return_value={}),
              mock.patch.object(h,'source_pins',return_value={}),mock.patch.object(h,'peer_capture',return_value=capture),
              mock.patch.object(h,'read_configured_listeners'),mock.patch.object(h,'require_absent') as absent):
            descriptor=h.stage_trial(profile,prepared,build,{'sha256':'b'*64},report,save,vm,journal)
            trial=h.Trial(profile,descriptor,report,mock.Mock(),save)
            try:yield trial,profile,report,descriptor,original,module,absent
            finally:trial.close()

    def test_actual_config_exchange_restore_keeps_original_inode_attrs_and_all_build_bytes(self):
        with tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,profile,report,descriptor,original,module,absent):
            self.assertEqual(descriptor['candidateModule'],descriptor['originalModule'])
            self.assertEqual(descriptor['module'],module['path']);trial.guard()
            trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
            trial.start=mock.Mock(side_effect=lambda _:report.update(activePeer=dict(pid=56,start='124')))
            trial.run()
            self.assertTrue(report['complete']);self.assertTrue(report['originalFileRestored'])
            self.assertTrue(h.same_object(h.file_record(trial.swap_file),original))
            self.assertEqual(trial.swap_file.read_bytes(),CONFIG_BODY)
            self.assertTrue(h.same_object(h.file_record(trial.module),module))
            self.assertEqual(report['moduleRecord'],module)
            self.assertEqual(report['slotRetired']['sha256'],descriptor['unitCachePlan']['candidateSha256'])
            h.check_build_tree(descriptor['buildProofValue'],module['sha256'])
            self.assertEqual(trial.start.call_args_list,[mock.call('patched'),mock.call('restored-original')])
            self.assertEqual(report['events'][-1]['trialMode'],h.CONFIG_TRIAL)
            self.assertFalse(report['events'][-1]['acceptance'])

    def test_readonly_preparation_requires_loaded_original_module_and_exact_pinned_config(self):
        for changed in ('none','loaded-module','plan'):
            with self.subTest(changed=changed),tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,profile,_,descriptor,_,module,_):
                mapped=copy.deepcopy(module)
                if changed=='loaded-module':mapped['sha256']='f'*64
                plan=copy.deepcopy(descriptor['unitCachePlan'])
                if changed=='plan':plan['candidateSha256']='f'*64
                vm=mock.Mock()
                with mock.patch.object(h,'host_identity',return_value={'bootId':BOOT}),mock.patch.object(h,'loaded_module',return_value={'file':mapped}):
                    args=(profile,{'sha256':'p'*64},descriptor['buildProofValue'],descriptor['buildProof'],{'guestBootId':BOOT},vm,mock.Mock())
                    if changed=='none':
                        result=h.prepare_report(*args,unit_cache=plan)
                        self.assertEqual(result['case'],'host-peer-config-recovery-prerequisites')
                        self.assertEqual(result['configTrial']['plan'],plan);vm.console.assert_called_once()
                    else:
                        with self.assertRaises(ValueError):h.prepare_report(*args,unit_cache=plan)
                        vm.console.assert_not_called()

    def test_interruption_after_real_atomic_swap_reconciles_then_rolls_back_without_false_pass(self):
        with tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,_,report,_,original,module,_):
            trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
            trial.start=mock.Mock(side_effect=lambda _:report.update(activePeer=dict(pid=56,start='124')))
            real=h.exchange_at;calls=[]
            def interrupted(*args):
                real(*args);calls.append(args)
                if len(calls)==1:raise KeyboardInterrupt('after atomic config swap')
            with mock.patch.object(h,'exchange_at',side_effect=interrupted):trial.run()
            self.assertFalse(report['complete']);self.assertIn('after atomic config swap',report['error'])
            self.assertTrue(report['originalServerReady']);self.assertFalse(report['recoveryPending'])
            self.assertTrue(h.same_object(h.file_record(trial.swap_file),original))
            self.assertTrue(h.same_object(h.file_record(trial.module),module))
            self.assertTrue(any(x['state']=='exchange-reconciled' for x in report['events']))

    def test_unknown_startup_generation_refuses_config_rollback_overwrite(self):
        with tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,_,report,descriptor,_,module,absent):
            trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
            trial.start=mock.Mock(side_effect=TimeoutError('unknown startup'))
            def no_foreign(*_):
                if report['configRecord']['sha256']==descriptor['unitCachePlan']['candidateSha256']:
                    raise ValueError('unknown generation present')
            absent.side_effect=no_foreign;trial.run()
            self.assertFalse(report['complete']);self.assertTrue(report['recoveryPending'])
            self.assertIn('unknown startup',report['error']);self.assertIn('unknown generation',report['rollbackError'])
            self.assertEqual(sha(trial.swap_file.read_bytes()),descriptor['unitCachePlan']['candidateSha256'])
            self.assertTrue(h.same_object(h.file_record(trial.module),module))

    def test_changed_owned_files_or_same_bytes_foreign_inode_refuse_before_exchange(self):
        for what in ('config','config-inode','mode','module','slot','backup','candidate'):
            with self.subTest(what=what),tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,_,report,descriptor,_,_,_):
                if what=='config':trial.swap_file.write_bytes(b'foreign config')
                if what=='config-inode':
                    clone=trial.swap_file.with_name('foreign');clone.write_bytes(CONFIG_BODY);clone.chmod(0o640);os.replace(clone,trial.swap_file)
                if what=='mode':trial.swap_file.chmod(0o777)
                if what=='module':trial.module.write_bytes(b'foreign module')
                if what=='slot':trial.slot.write_bytes(b'foreign slot')
                if what=='backup':pathlib.Path(descriptor['backup']['path']).write_bytes(b'foreign backup')
                if what=='candidate':pathlib.Path(descriptor['candidateConfig']['path']).write_bytes(b'foreign candidate')
                with mock.patch.object(h,'exchange_at') as swap,self.assertRaises(ValueError):trial.exchange(descriptor['unitCachePlan']['candidateSha256'])
                swap.assert_not_called()

    def test_pinned_descriptor_and_journal_reject_cross_mode_or_arbitrary_target(self):
        with tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,profile,report,descriptor,_,_,_):
            pin=report['descriptor'];pp=report['inputs']['profile']
            h.validate_descriptor(descriptor,pin,profile,pp);h.validate_journal(report,descriptor,pin)
            for field,value in (('trialMode',h.MODULE_TRIAL),('configPath',str(pathlib.Path(d)/'foreign')),
                    ('candidateModule',{'sha256':'foreign'}),('moduleChanged',True),('unitCachePlan',{})):
                bad=copy.deepcopy(descriptor);bad[field]=value
                with self.subTest(field=field),self.assertRaises((ValueError,KeyError)):h.validate_descriptor(bad,pin,profile,pp)
            bad=copy.deepcopy(report);bad['trialMode']=h.MODULE_TRIAL
            with self.assertRaises(ValueError):h.validate_journal(bad,descriptor,pin)

    def test_config_deadline_is_not_extended_and_expiry_prevents_exchange(self):
        with tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,_,_,descriptor,original,_,_):
            trial.deadline=time.monotonic()-1;deadline=trial.deadline
            with mock.patch.object(h,'exchange_at') as swap,self.assertRaisesRegex(ValueError,'deadline'):
                trial.exchange(descriptor['unitCachePlan']['candidateSha256'])
            swap.assert_not_called();self.assertEqual(trial.deadline,deadline)
            self.assertTrue(h.same_object(h.file_record(trial.swap_file),original))

    def test_parent_death_watchdog_restores_known_config_pair_under_existing_lock(self):
        with tempfile.TemporaryDirectory() as d,self.staged(d) as (trial,profile,report,descriptor,original,module,_):
            report['activePeer']=None;trial.exchange(descriptor['unitCachePlan']['candidateSha256'])
            peer=dict(pid=56,start='124',argv=descriptor['peerArgv'])
            report['activePeer']=peer;trial.event(dict(state='owned-peer-identified',peer=peer))
            reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
            locks=[];owned=[]
            @contextlib.contextmanager
            def lock(_):
                locks.append('lock')
                try:yield 9
                finally:locks.append('unlock')
            def factory(profile,value,journal,reads,save):
                self.assertEqual(locks,['lock'])
                child=h.Trial(profile,value,journal,reads,save);owned.append(child)
                child.stop_active=mock.Mock(side_effect=lambda:journal.update(activePeer=None))
                child.start=mock.Mock(side_effect=lambda _:journal.update(activePeer=dict(pid=57,start='125')))
                return child
            with (mock.patch.object(h,'controller_alive',side_effect=[True,False]),
                  mock.patch.object(h,'verify_target_lock'),mock.patch.object(h,'ReadCommands',return_value=reader)):
                result=h.watchdog(profile,report['inputs']['profile'],descriptor,report['descriptor'],500,123,
                    seconds=1,lock=lock,factory=factory)
            self.assertEqual(locks,['lock','unlock']);self.assertTrue(result['complete']);self.assertTrue(result['fired'])
            self.assertEqual(result['case'],'host-peer-config-watchdog')
            self.assertTrue(h.same_object(h.file_record(trial.swap_file),original))
            self.assertTrue(h.same_object(h.file_record(trial.module),module))
            closed=json.loads(pathlib.Path(descriptor['journalPath']).read_text())
            self.assertTrue(closed['watchdogRestored']);self.assertFalse(closed['complete'])
            self.assertTrue(closed['originalConfigRestored']);self.assertTrue(closed['originalModuleUnchanged'])
            self.assertIsNone(owned[0].fd)

    def test_offline_config_plan_is_explicit_original_module_and_cold_uses_existing_bounds(self):
        for cold in (False,True):
            with self.subTest(cold=cold),tempfile.TemporaryDirectory() as d:
                p,argv=ControllerTests().files(d)
                pin=put(p/'retained-config',CONFIG_BODY)
                argv+=['--unit-cache-500','--unit-cache-config',pin['path'],'--unit-cache-config-sha256',pin['sha256']]
                if cold:
                    argv+=['--cold-cycles','3','--verify-workload']
                    for name,flag,digest in (('before','before','before-sha256'),('wire','wire-clients','wire-sha256')):
                        item=put(p/name,b'{}');argv+=['--'+flag,item['path'],'--'+digest,item['sha256']]
                with (mock.patch.object(cli,'validate_build',return_value=dict(originalSha256='original',candidateSha256='patched')),
                      mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'workload_inputs',return_value={}),
                      mock.patch.object(cli,'target_lock',side_effect=AssertionError('live access')),contextlib.redirect_stdout(io.StringIO())):
                    self.assertEqual(cli.main(argv),0)
                report=json.loads((p/'evidence/result.json').read_text())
                self.assertEqual(report['case'],'host-peer-config-controller');self.assertEqual(report['trialMode'],h.CONFIG_TRIAL)
                self.assertEqual(report['plan']['candidateSha256'],'original');self.assertFalse(report['plan']['binaryPatchSelected'])
                self.assertEqual(report['unitCachePlan']['unitCache'],500);self.assertFalse(report['moduleChanged'])
                self.assertEqual(report['limits']['maxPeerConfigBytes'],h.MAX_CONFIG)
                self.assertEqual(report['limits']['maxTrialSeconds'],h.COLD_SECONDS if cold else h.MAX_SECONDS)
                self.assertFalse(report['acceptance']);self.assertFalse(report['coldAccepted'])

    def test_preparation_modes_cannot_cross_before_staging_or_live_calls(self):
        for config in (False,True):
            with self.subTest(config=config),tempfile.TemporaryDirectory() as d:
                p,argv=ControllerTests().files(d,'trial');build_pin=h.read_file(p/'proof')[1]
                opposite=h.MODULE_TRIAL if config else h.CONFIG_TRIAL
                prior=dict(case=h.trial_case(opposite),trialMode=opposite,phase='prepare',state='closed',complete=True,
                    sourceUnchanged=True,inputsUnchanged=True,toolHashes={},inputs=dict(build=build_pin),preparation={})
                pin=put(p/'preparation',json.dumps(prior).encode())
                argv+=['--prepare-proof',pin['path'],'--prepare-sha256',pin['sha256']]
                if config:
                    config_pin=put(p/'config',CONFIG_BODY)
                    argv+=['--unit-cache-500','--unit-cache-config',config_pin['path'],'--unit-cache-config-sha256',config_pin['sha256']]
                with (mock.patch.object(cli,'validate_build',return_value=dict(originalSha256='original')),mock.patch.object(cli,'source_pins',return_value={}),
                      mock.patch.object(cli,'BoundedConsole') as vm,mock.patch.object(cli,'stage_trial') as stage,
                      contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as raised):cli.main(argv)
                self.assertEqual(raised.exception.code,2);vm.assert_not_called();stage.assert_not_called()
                self.assertFalse((p/'evidence').exists())


class StopTests(unittest.TestCase):
    def stop(self,changed=False,ready=True):
        expected=dict(pid=500,start='123',argv=['owned']);capture=mock.Mock()
        capture.identity.side_effect=[expected,dict(expected,start='124') if changed else expected]
        with (mock.patch.object(h.os,'pidfd_open',return_value=18) as opened,
              mock.patch.object(h.signal,'pidfd_send_signal') as sent,
              mock.patch.object(h.select,'select',return_value=([18] if ready else [],[],[])),
              mock.patch.object(h.os,'close') as closed):
            error=None
            try:h.pidfd_stop(expected,capture,mock.Mock())
            except Exception as e:error=e
        return error,opened,sent,closed

    def test_exact_owned_pidfd_sigterm_and_close(self):
        error,opened,sent,closed=self.stop()
        self.assertIsNone(error);opened.assert_called_once_with(500,0)
        sent.assert_called_once_with(18,h.signal.SIGTERM);closed.assert_called_once_with(18)

    def test_reused_identity_or_timeout_never_force_kills(self):
        error,_,sent,closed=self.stop(changed=True)
        self.assertIsInstance(error,ValueError);sent.assert_not_called();closed.assert_called_once()
        error,_,sent,closed=self.stop(ready=False)
        self.assertIsInstance(error,TimeoutError);self.assertEqual(sent.call_count,1)
        self.assertEqual(sent.call_args.args[1],h.signal.SIGTERM)

    def test_directory_fsync_failure_prevents_intent_signal(self):
        with tempfile.TemporaryDirectory() as d:
            expected=dict(pid=500,start='123');capture=mock.Mock();capture.identity.return_value=expected
            sync,close=os.fsync,os.close
            def fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):raise OSError('directory durability unavailable')
                sync(fd)
            with (mock.patch.object(h.os,'pidfd_open',return_value=888888),
                  mock.patch.object(h.signal,'pidfd_send_signal') as sent,
                  mock.patch.object(h.os,'fsync',side_effect=fsync),
                  mock.patch.object(h.os,'close',side_effect=lambda fd:None if fd==888888 else close(fd)),
                  self.assertRaises(OSError)):
                h.pidfd_stop(expected,capture,lambda row:h.save_report(pathlib.Path(d)/'journal',row))
            sent.assert_not_called()


class MemoryTrial(h.Trial):
    def __init__(self,failure=None,rollback_failure=False):
        self.descriptor=dict(originalModule=dict(sha256='original'),candidateModule=dict(sha256='candidate'),peerArgv=['peer'])
        self.report=dict(moduleRecord=dict(sha256='original'),activePeer=dict(pid=55),events=[])
        self.module=pathlib.Path('/fake/module')
        self.save=mock.Mock();self.actions=[];self.failure=failure;self.rollback_failure=rollback_failure
    def guard(self):return self.report['moduleRecord']
    def reconcile(self):pass
    def retire_slot(self):self.actions.append('retire')
    def stop_active(self):
        self.actions.append('stop')
        if self.failure=='stop':self.failure=None;raise ValueError('original stop failure')
        self.report['activePeer']=None
    def exchange(self,wanted):
        self.actions.append('swap-'+wanted)
        if wanted=='candidate' and self.failure=='swap':raise ValueError('original exchange failure')
        if wanted=='original' and self.rollback_failure:raise ValueError('rollback exchange failure')
        self.report['moduleRecord']['sha256']=wanted
    def start(self,label):
        self.actions.append(label)
        if label=='patched' and self.failure=='start':raise KeyboardInterrupt('original startup interruption')
        self.report['activePeer']=dict(pid=56 if label=='patched' else 57)
    def readiness(self,label):self.actions.append(label)


class LifecycleTests(unittest.TestCase):
    def test_trial_complete_means_only_roundtrip_server_readiness(self):
        trial=MemoryTrial();trial.run()
        self.assertEqual(trial.actions,['stop','swap-candidate','patched','stop','swap-original','restored-original','retire'])
        self.assertTrue(trial.report['complete']);self.assertFalse(trial.report['events'][-1]['acceptance'])
        self.assertFalse(trial.report['events'][-1]['workloadVerified'])

    def test_stop_swap_start_failure_restores_original_and_keeps_error(self):
        for phase in ('stop','swap','start'):
            with self.subTest(phase=phase):
                trial=MemoryTrial(phase)
                with mock.patch.object(h,'require_absent'):trial.run()
                self.assertFalse(trial.report['complete']);self.assertIn('original',trial.report['error'])
                self.assertTrue(trial.report['originalServerReady']);self.assertEqual(trial.report['moduleRecord']['sha256'],'original')

    def test_original_error_survives_failed_rollback(self):
        trial=MemoryTrial('start',True);trial.run()
        self.assertIn('original startup interruption',trial.report['error'])
        self.assertIn('rollback exchange failure',trial.report['rollbackError'])
        self.assertTrue(trial.report['recoveryPending']);self.assertFalse(trial.report['complete'])

    def test_event_bound_refuses_unbounded_journal(self):
        trial=MemoryTrial();trial.report['events']=[{}]*h.MAX_EVENTS
        with self.assertRaises(ValueError):trial.event(dict(state='extra'))

    def test_unknown_startup_generation_is_not_adopted_for_stop(self):
        trial=object.__new__(h.Trial);trial.report=dict(activePeer=None);trial.descriptor=dict(peerArgv=['peer']);trial.module=pathlib.Path('/fake/module')
        with mock.patch.object(h,'require_absent',side_effect=ValueError('unknown generation')) as absent,self.assertRaises(ValueError):trial.stop_active()
        absent.assert_called_once()

    def test_recorded_exchange_gap_reconciles_only_exact_two_objects(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);before=put(p/'module',b'original');staged=put(p/'slot',b'candidate')
            trial=object.__new__(h.Trial);trial.module=p/'module';trial.slot=p/'slot';trial.save=mock.Mock()
            trial.report=dict(moduleRecord=before,slotRecord=staged,events=[dict(state='exchange-intent',before=before,staged=staged)])
            fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
            try:h.exchange_at(fd,'module','slot')
            finally:os.close(fd)
            trial.reconcile();self.assertTrue(h.same_object(trial.report['moduleRecord'],staged))
            trial.report['events']=[dict(state='exchange-intent',before=before,staged=staged)]
            (p/'module').write_bytes(b'foreign')
            with self.assertRaises(ValueError):trial.reconcile()

    def test_actual_restore_readiness_refuses_replacement_of_recorded_peer(self):
        trial=object.__new__(h.Trial);old=dict(pid=55,start='123');new=dict(pid=56,start='124')
        trial.descriptor=dict(originalModule=dict(sha256='original'),candidateModule=dict(sha256='candidate'))
        trial.report=dict(activePeer=old,moduleRecord=dict(sha256='original'),events=[])
        trial.counter=0;trial.save=mock.Mock();trial.guard=mock.Mock(return_value=trial.report['moduleRecord'])
        trial.reconcile=mock.Mock();trial.stop_active=mock.Mock(side_effect=ValueError('original stop check error'))
        trial.capture=mock.Mock();trial.capture.identity.return_value=new;trial.reader=mock.Mock()
        with mock.patch.object(h,'loaded_module') as mapped:trial.run()
        self.assertEqual(trial.report['activePeer'],old);self.assertFalse(trial.report['complete'])
        self.assertTrue(trial.report['recoveryPending']);self.assertNotIn('originalServerReady',trial.report)
        self.assertIn('no readiness adoption',trial.report['rollbackError']);mapped.assert_not_called();trial.reader.read.assert_not_called()


class ColdIdentityTests(unittest.TestCase):
    def chain(self,cycles=3):
        original=dict(pid=11,startTime=22,argv=['exact-qemu'],imageIdentity={'inode':8},rigRoot='/owned')
        descriptor=dict(vmIdentity=original,coldCycles=cycles);events=[];current=original
        for number in range(1,cycles+1):
            for stage in ('pinned','poweroff-intent','stopped','resume-intent'):
                events.append(dict(state='cold-vm-transition',stage=stage,cycle=number,identity=current))
            current={**current,'pid':11+number,'startTime':22+number}
            events.append(dict(state='cold-vm-transition',stage='resumed',cycle=number,identity=current))
        return descriptor,events,current

    def test_three_exact_generations_and_no_unrecorded_pid_adoption(self):
        descriptor,events,current=self.chain()
        self.assertEqual(h.cold_vm_chain(descriptor,events),(current,None))
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);put(root/'work/qemu.pid',b'14')
            with (mock.patch.object(h.vm_boot,'validate'),mock.patch.object(h.vm_boot,'process',return_value={'pid':14}),
                  mock.patch.object(h.vm_boot,'capture',return_value=current)):
                self.assertFalse(h.trial_vm_guard(descriptor,dict(events=events),root))
                with self.assertRaisesRegex(ValueError,'unrecorded'):
                    h.trial_vm_guard(descriptor,dict(events=events[:-1]),root)

    def test_launch_field_changes_order_and_cycle_overrun_refused(self):
        for field in ('argv','imageIdentity','rigRoot','pid','startTime','order','cycle'):
            with self.subTest(field=field):
                descriptor,events,_=self.chain(1)
                if field=='order':events.pop(2)
                elif field=='cycle':descriptor['coldCycles']=0
                else:events[-1]['identity']={**events[-1]['identity'],field:None}
                with self.assertRaises(ValueError):h.cold_vm_chain(descriptor,events)

    def test_stopped_rollback_requires_durable_absence_and_no_image_openers(self):
        descriptor,events,_=self.chain(1)
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            with mock.patch.object(h.vm_boot,'validate') as validate,mock.patch.object(h.vm_boot,'image_openers',return_value=[]) as opened:
                self.assertTrue(h.trial_vm_guard(descriptor,dict(events=events[:3]),root));validate.assert_called()
                with self.assertRaisesRegex(ValueError,'absence'):
                    h.trial_vm_guard(descriptor,dict(events=events[:2]),root)
                opened.return_value=[99]
                with self.assertRaisesRegex(ValueError,'absence'):
                    h.trial_vm_guard(descriptor,dict(events=events[:3]),root)

    def test_default_pid_guard_remains_exact(self):
        with mock.patch.object(h.vm_boot,'capture',return_value=dict(pid=12)):
            with self.assertRaisesRegex(ValueError,'QEMU identity'):
                h.trial_vm_guard(dict(vmIdentity=dict(pid=11)),{},pathlib.Path('/owned'))

    def test_actual_cold_callback_save_failure_does_not_authorize_resume(self):
        descriptor,events,current=self.chain(1);trial=h.Trial.__new__(h.Trial)
        descriptor.update(hostIdentity={},toolHashes={});trial.descriptor=descriptor
        trial.report=dict(events=events[:4],activePeer={},moduleRecord={});trial.root=pathlib.Path('/owned');trial.module=pathlib.Path('/owned/module')
        trial.capture=mock.Mock();trial.capture.identity.return_value={}
        trial.save=mock.Mock(side_effect=OSError('durable save failure'))
        with (mock.patch.object(h.vm_boot,'validate'),mock.patch.object(h.vm_boot,'capture',return_value=current),
              mock.patch.object(h,'source_pins',return_value={}),mock.patch.object(h,'host_identity',return_value={}),
              mock.patch.object(h,'file_record',return_value={}),mock.patch.object(h,'same_object',return_value=True)):
            with self.assertRaisesRegex(OSError,'durable save'):trial.cold_transition('resumed',1,current)
        # The in-memory record cannot be used after failed durability either.
        self.assertNotEqual(trial.report['events'][-1].get('stage'),'resumed')

    def test_config_cold_transition_requires_exact_config_as_well_as_original_module(self):
        for changed in (False,True):
            with self.subTest(changed=changed):
                descriptor,events,current=self.chain(1);trial=h.Trial.__new__(h.Trial)
                descriptor.update(hostIdentity={},toolHashes={},trialMode=h.CONFIG_TRIAL,configPath='/owned/work/accel-ppp.conf')
                trial.descriptor=descriptor;trial.report=dict(events=events[:4],activePeer={},moduleRecord={'inode':1},configRecord={'inode':2})
                trial.root=pathlib.Path('/owned');trial.module=pathlib.Path('/owned/module');trial.capture=mock.Mock()
                trial.capture.identity.return_value={};trial.save=mock.Mock()
                def file_record(path,maximum):
                    return {'inode':1} if path==trial.module else {'inode':3 if changed else 2}
                with (mock.patch.object(h.vm_boot,'validate'),mock.patch.object(h.vm_boot,'capture',return_value=current),
                      mock.patch.object(h,'source_pins',return_value={}),mock.patch.object(h,'host_identity',return_value={}),
                      mock.patch.object(h,'file_record',side_effect=file_record)):
                    if changed:
                        with self.assertRaisesRegex(ValueError,'trial config changed'):trial.cold_transition('resumed',1,current)
                        trial.save.assert_not_called()
                    else:
                        trial.cold_transition('resumed',1,current);trial.save.assert_called_once()
                self.assertEqual(trial.report['events'][-1].get('stage'),'resume-intent' if changed else 'resumed')


class RecoveryTests(unittest.TestCase):
    def inputs(self,d):
        root,profile,_=fixture(d);pp=dict(sha256='a'*64)
        directory=pathlib.Path(d)/'manual';raw=put(directory/'0001-after-0-boot.stdout',(BOOT+'\n').encode())
        config=put(root/'recovery/config',b'config');image=put(root/'recovery/image',b'stopped image')
        manual=dict(case='manual-lab-mapping-recovery',complete=True,inputsUnchanged=True,target='bm-scale-s500',ssh='127.0.0.1:2222',
            profileSha256=pp['sha256'],backup=dict(path=config['path'],sha256=config['sha256']),
            forwarding=dict(complete=True,sha256='b'*64),runs=[dict(label='after-0-boot',file='0001-after-0-boot',exit=0,stdoutSha256=raw['sha256'])])
        forwarding=dict(state='passed',complete=True,sourceUnchanged=True,profileUnchanged=True,inputsUnchanged=True,profileSha256=pp['sha256'],
            plan=dict(case='forwarding',target=dict(name='bm-scale-s500'),requestedLoad=dict(wanInterfaces=500,lanClientIps=1000)))
        cold=dict(case='cold-boots',target='bm-scale-s500',profileSha256=pp['sha256'],requestedLoad=dict(wan=500,lan=1000),
            inputsUnchanged=True,ssh='127.0.0.1:2222',finishedAt='closed',complete=False,restored=False,cycles=[dict(guestBootId=BOOT,
            backup=dict(path=image['path'],sourceUnchanged=True,noOpeners=True,bytes=image['bytes'],sourceSha256=image['sha256'],backupSha256=image['sha256']))])
        return manual,dict(path=str(directory/'result.json')),forwarding,dict(sha256='b'*64),cold,dict(sha256='c'*64),profile,pp

    def test_recovery_keeps_failed_cold_and_historical_image_scope(self):
        with tempfile.TemporaryDirectory() as d:
            result=h.recovery_inputs(*self.inputs(d))
            self.assertEqual(result['guestBootId'],BOOT);self.assertFalse(result['coldComplete']);self.assertFalse(result['coldRestored'])
            self.assertIn('historical',result['imageScope']);self.assertIn('no fresh',result['workloadScope'])

    def test_wrong_boot_backup_hash_load_or_manual_scope_refused(self):
        for field in ('boot','image','load','manual'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                args=self.inputs(d)
                if field=='boot':args[4]['cycles'][0]['guestBootId']='other'
                if field=='image':args[4]['cycles'][0]['backup']['backupSha256']='0'*64
                if field=='load':args[2]['plan']['requestedLoad']['wanInterfaces']=499
                if field=='manual':args[0]['target']='bm-upgrade-acceptance'
                with self.assertRaises(ValueError):h.recovery_inputs(*args)

    def test_cold_scope_or_unread_source_fields_refused(self):
        for field in ('case','target','profileSha256','requestedLoad','inputsUnchanged'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                args=self.inputs(d);args[4].pop(field)
                with self.assertRaises(ValueError):h.recovery_inputs(*args)

    def completed(self,d):
        args=self.inputs(d);cold=args[4];directory=pathlib.Path(d)/'closed-cold'
        guest='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee';last=cold['cycles'][0]
        last.update(cycle=1,guestBootId=guest,complete=True,proof=dict(guestBootId=guest,
            stableFields=['config','packages','firmware','module','luci','native','networkInit','nft','publishers'],
            kernelProof=dict(wanCount=500,lanCount=1000,movedClients=[],remapAllowed=False,
                clientIdentitiesUnchanged=True,foreignRuleOrderUnchanged=True,unrelatedRoutesUnchanged=True,nonPppLinksUnchanged=True)))
        cold.update(complete=True,restored=True,requestedCycles=1);args[5]['path']=str(directory/'result.json')
        boot=put(directory/'0002-cycle-1-restored-0-boot.stdout',(guest+'\n').encode())
        cold['runs']=[dict(label='cycle-1-restored-0-boot',file='0002-cycle-1-restored-0-boot',exit=0,stdoutSha256=boot['sha256'])]
        raw=dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',guestBootId=guest,clients=1000,
            errors=[],results=[dict(exit=0)]*1000,selected=[{}]*1000,observed=[{}]*2000)
        forward=put(directory/'forwarding-cycle-1/raw.json',json.dumps(raw).encode())
        cold['children']=[dict(label='forwarding-cycle-1',complete=True,exit=0,rawSha256=forward['sha256'],
            plan=dict(case='forwarding',target=dict(name='bm-scale-s500'),requestedLoad=dict(wanInterfaces=500,lanClientIps=1000)))]
        return args,raw,pathlib.Path(forward['path'])

    def test_completed_latest_cold_witness_keeps_manual_boot_historical(self):
        with tempfile.TemporaryDirectory() as d:
            args,_,_=self.completed(d);result=h.recovery_inputs(*args)
            self.assertNotEqual(result['guestBootId'],BOOT);self.assertEqual(result['manualRecoveryGuestBootId'],BOOT)
            self.assertEqual(result['currentColdWitness']['latestCycle'],1)
            self.assertTrue(result['coldComplete']);self.assertIn('own prepare verifies current boot',result['currentColdWitness']['qualification'])

    def test_current_cold_boot_strict_proof_forward_hash_and_row_counts_refused(self):
        for change in ('boot','strict','forward-hash','counts','current-raw-boot','incomplete-cycle'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as d:
                args,raw,path=self.completed(d);cold=args[4]
                if change=='boot':cold['runs'][0]['stdoutSha256']='0'*64
                if change=='strict':cold['cycles'][0]['proof']['kernelProof']['movedClients']=['client']
                if change=='forward-hash':cold['children'][0]['rawSha256']='0'*64
                if change=='counts':raw['observed'].pop()
                if change=='current-raw-boot':raw['guestBootId']=BOOT
                if change=='incomplete-cycle':cold['cycles'][0]['complete']=False
                if change in ('counts','current-raw-boot'):
                    body=json.dumps(raw).encode();path.write_bytes(body);cold['children'][0]['rawSha256']=sha(body)
                with self.assertRaises(ValueError):h.recovery_inputs(*args)


class WatchdogTests(unittest.TestCase):
    def run_guard(self,d,mode):
        private=pathlib.Path(d);descriptor=dict(journalPath=str(private/'journal'));pin=dict(path=str(private/'descriptor'),sha256='a'*64)
        h.save_report(private/'journal',dict(phase='trial'))
        if mode=='disarm':(private/'disarm').write_text('a'*64+'\n')
        factory=mock.Mock();trial=factory.return_value
        if mode in ('unknown','close-error','pending-child'):trial.restore.side_effect=ValueError('unknown startup generation')
        reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
        if mode=='close-error':
            trial.close.side_effect=[OSError('original close failed'),None]
            reader.close.side_effect=[OSError('reader close failed'),dict(stopped=True)]
        if mode=='pending-child':reader.close.side_effect=[dict(stopped=False,pendingChildPid=777),dict(stopped=True)]
        alive=iter([True,False]) if mode!='disarm' else iter([True])
        lock=mock.Mock(return_value=contextlib.nullcontext(9))
        if mode=='lock':lock.side_effect=RuntimeError('another job owns lock')
        with (mock.patch.object(h,'validate_descriptor',return_value=private),
              mock.patch.object(h,'controller_alive',side_effect=lambda *_:next(alive)),
              mock.patch.object(h,'pinned_json',return_value=(descriptor,pin)),
              mock.patch.object(h,'validate_journal'),mock.patch.object(h,'verify_target_lock'),
              mock.patch.object(h,'ReadCommands',return_value=reader)):
            result=h.watchdog({}, {},descriptor,pin,500,123,lock=lock,factory=factory,seconds=1)
        return result,trial,reader,lock

    def test_disarmed_watchdog_never_takes_lock_or_mutates(self):
        with tempfile.TemporaryDirectory() as d:
            result,trial,_,lock=self.run_guard(d,'disarm')
        self.assertTrue(result['complete']);self.assertFalse(result['fired']);lock.assert_not_called();trial.restore.assert_not_called()

    def test_parent_death_known_generation_restores_under_target_lock(self):
        with tempfile.TemporaryDirectory() as d:result,trial,reader,lock=self.run_guard(d,'restore')
        self.assertTrue(result['fired']);self.assertTrue(result['complete']);trial.restore.assert_called_once()
        self.assertGreaterEqual(reader.close.call_count,1);lock.assert_called_once()

    def test_unknown_generation_and_busy_lock_remain_pending(self):
        for mode in ('unknown','lock'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                result,trial,_,_=self.run_guard(d,mode)
                self.assertFalse(result['complete']);self.assertTrue(result['recoveryPending'])
                if mode=='lock':trial.restore.assert_not_called()

    def test_primary_restore_error_survives_cleanup_errors_and_pending_retry(self):
        for mode in ('close-error','pending-child'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                result,trial,reader,_=self.run_guard(d,mode)
                self.assertIn('unknown startup generation',result['error']);self.assertFalse(result['complete'])
                self.assertTrue(result['recoveryPending']);self.assertTrue(result['childCleanup']['stopped'])
                self.assertEqual(reader.close.call_count,2)
                if mode=='close-error':self.assertEqual(trial.close.call_count,2)

    def test_controller_pid_start_reuse_and_zombie_are_not_alive(self):
        with tempfile.TemporaryDirectory() as d:
            fields=['S']+['0']*18+['123'];raw='500 (owned) '+' '.join(fields)
            put(pathlib.Path(d)/'500/stat',raw.encode())
            self.assertTrue(h.controller_alive(500,123,pathlib.Path(d)))
            self.assertFalse(h.controller_alive(500,124,pathlib.Path(d)))
            put(pathlib.Path(d)/'500/stat',raw.replace(') S',') Z').encode())
            self.assertFalse(h.controller_alive(500,123,pathlib.Path(d)))


class WatchdogStartupTests(unittest.TestCase):
    """Portable startup/CLI boundaries; actual atomic restore remains POSIX coverage."""
    def setUp(self):
        if os.name!='nt':return
        # NTFS stat/fstat timestamp precision is not the Linux metadata protocol.
        # Windows runs only the explicit mocked file/CLI adapter layer; POSIX
        # executes these same cases using the unchanged actual read_file fences.
        def read(path,maximum=h.MAX_FILE):
            path=pathlib.Path(os.path.abspath(path));body=path.read_bytes();row=path.stat()
            if len(body)>maximum:raise ValueError('input exceeds byte limit')
            return body,dict(path=str(path),bytes=len(body),sha256=sha(body),
                identity=dict(device=row.st_dev,inode=row.st_ino,size=row.st_size,uid=getattr(row,'st_uid',0)))
        def pinned(path,digest):
            body,pin=read(path)
            if pin['sha256']!=digest:raise ValueError('pin differs')
            return h.decode(body),pin
        for owner,name,value in ((h,'read_file',read),(h,'pinned_json',pinned),
                (cli,'read_file',read),(cli,'pinned_json',pinned),(cli,'pinned_workload_json',pinned)):
            patcher=mock.patch.object(owner,name,side_effect=value);patcher.start();self.addCleanup(patcher.stop)
    def put(self,path,body):
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('wb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
        return h.file_record(path)
    def fixture(self,directory,mode=h.CONFIG_TRIAL):
        private=pathlib.Path(directory);pin=self.put(private/'descriptor.json',json.dumps(dict(trialMode=mode)).encode())
        controller=dict(pid=123,startTime=456)
        ack=dict(schema=1,case=h.trial_case(mode,'watchdog'),trialMode=mode,armed=True,fired=False,
            complete=False,acceptance=False,recoveryPending=True,controller=controller,
            descriptor={key:pin[key] for key in ('path','bytes','sha256','identity')})
        guard=h.WatchdogChild({'path':str(private/'profile')},pin,private);guard.child=mock.Mock(pid=777);guard.child.poll.return_value=None
        return guard,controller,ack

    def wait(self,guard,controller,report,**kwargs):
        return h.wait_watchdog_ack(guard,controller,report,mode=h.CONFIG_TRIAL,**kwargs)

    def test_delayed_exact_ack_after_five_seconds_is_bounded_and_retained(self):
        with tempfile.TemporaryDirectory() as d:
            guard,controller,ack=self.fixture(d);clock=[0.];report={}
            def sleep(seconds):
                clock[0]+=seconds
                if clock[0]>=34 and not (guard.private/'watchdog.json').exists():self.put(guard.private/'watchdog.json',json.dumps(ack).encode())
            self.assertEqual(self.wait(guard,controller,report,clock=lambda:clock[0],sleep=sleep),ack)
            self.assertGreater(report['watchdogStartup']['elapsedSeconds'],5)
            self.assertLess(report['watchdogStartup']['elapsedSeconds'],35)
            self.assertEqual(report['watchdogStartup']['maxSeconds'],90)
            self.assertTrue(report['watchdogStartup']['acknowledged'])
            self.assertEqual(report['watchdogStartup']['receipt']['sha256'],sha((guard.private/'watchdog.json').read_bytes()))
            guard.child.terminate.assert_not_called();guard.child.kill.assert_not_called()

    def test_timeout_retains_independent_child_without_disarm_or_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            guard,controller,_=self.fixture(d);clock=[0.];report={}
            with self.assertRaisesRegex(TimeoutError,'before mutations'):
                self.wait(guard,controller,report,seconds=1,clock=lambda:clock[0],sleep=lambda seconds:clock.__setitem__(0,clock[0]+seconds))
            self.assertFalse(report['watchdogStartup']['acknowledged'])
            self.assertLessEqual(clock[0],1);self.assertFalse(guard.pending()['stopped'])
            self.assertFalse((guard.private/'disarm').exists());guard.child.kill.assert_not_called()

    def test_early_exit_refuses_before_ack_read(self):
        with tempfile.TemporaryDirectory() as d:
            guard,controller,ack=self.fixture(d);self.put(guard.private/'watchdog.json',json.dumps(ack).encode());guard.child.poll.return_value=7
            with mock.patch.object(h,'read_file',side_effect=AssertionError('read after exit')):
                with self.assertRaisesRegex(ValueError,'exited before arming: 7'):self.wait(guard,controller,{},clock=lambda:0)

    def test_receipt_exact_controller_descriptor_case_and_state_are_required(self):
        for fault in ('path','bytes','sha256','identity','controller','schema','case','trialMode','armed','fired','complete','acceptance','recoveryPending'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                guard,controller,ack=self.fixture(d)
                if fault in ('path','bytes','sha256','identity'):ack['descriptor'][fault]='wrong'
                elif fault=='controller':ack['controller']={**controller,'startTime':457}
                elif type(ack[fault]) is bool:ack[fault]=not ack[fault]
                else:ack[fault]='wrong'
                self.put(guard.private/'watchdog.json',json.dumps(ack).encode());report={}
                with self.assertRaisesRegex(ValueError,'exact arm proof differs'):self.wait(guard,controller,report,clock=lambda:0)
                self.assertFalse(report['watchdogStartup']['acknowledged'])

    def test_malformed_unread_duplicate_and_oversize_receipts_refuse(self):
        for fault in ('malformed','array','duplicate','unread','oversize'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                guard,controller,ack=self.fixture(d);path=guard.private/'watchdog.json'
                body={'malformed':b'{','array':b'[]','duplicate':b'{"armed":true,"armed":true}',
                    'oversize':b' '* (h.WATCHDOG_RECEIPT_BYTES+1)}.get(fault,json.dumps(ack).encode())
                self.put(path,body);report={}
                manager=mock.patch.object(h,'read_file',side_effect=OSError('unread receipt')) if fault=='unread' else contextlib.nullcontext()
                with manager,self.assertRaises((ValueError,OSError)):self.wait(guard,controller,report,clock=lambda:0)
                self.assertFalse(report['watchdogStartup']['acknowledged'])

    def test_exit_during_read_and_closing_deadline_never_acknowledge(self):
        for fault in ('exit','deadline'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                guard,controller,ack=self.fixture(d);self.put(guard.private/'watchdog.json',json.dumps(ack).encode())
                clock=[0.];read=h.read_file;report={}
                def reading(*args):
                    result=read(*args)
                    if fault=='exit':guard.child.poll.return_value=9
                    else:clock[0]=90
                    return result
                with mock.patch.object(h,'read_file',side_effect=reading),self.assertRaises((ValueError,TimeoutError)):
                    self.wait(guard,controller,report,clock=lambda:clock[0])
                self.assertFalse(report['watchdogStartup']['acknowledged'])

    def test_invalid_startup_bounds_or_controller_identity_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            guard,controller,_=self.fixture(d)
            for seconds in (0,91,float('nan'),True):
                with self.subTest(seconds=seconds),self.assertRaises(ValueError):self.wait(guard,controller,{},seconds=seconds)
            for changed in ({'pid':True,'startTime':456},{'pid':123,'startTime':0}):
                with self.subTest(controller=changed),self.assertRaises(ValueError):self.wait(guard,changed,{})

    def test_worker_error_is_exclusive_bounded_and_never_replaces_parent_journal(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);private=root/'recovery/peer-trial-123';private.mkdir(parents=True)
            guard,controller,ack=self.fixture(private);journal=self.put(private/'journal.json',b'parent primary error')
            with mock.patch.object(h,'scale_profile',return_value=root):
                receipt=h.watchdog_startup_error({},dict(private=str(private)),guard.pin,controller,ValueError('source differs'))
                self.assertIsNotNone(receipt);self.assertLessEqual(receipt['bytes'],h.WATCHDOG_RECEIPT_BYTES)
                self.assertIsNone(h.watchdog_startup_error({},dict(private=str(private)),guard.pin,controller,RuntimeError('later error')))
            self.assertEqual(h.read_file(private/'journal.json')[1]['sha256'],journal['sha256'])
            self.put(private/'watchdog.json',json.dumps(ack).encode());report={}
            with self.assertRaisesRegex(ValueError,'source differs'):self.wait(guard,controller,report,clock=lambda:0)
            self.assertFalse(report['watchdogStartup']['acknowledged']);self.assertIn('source differs',report['watchdogStartup']['workerError'])

    def test_worker_error_geometry_and_publication_failure_preserve_primary(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);private=root/'recovery/peer-trial-123';private.mkdir(parents=True)
            guard,controller,_=self.fixture(private)
            with mock.patch.object(h,'scale_profile',return_value=root):
                self.assertIsNone(h.watchdog_startup_error({},dict(private=str(root)),guard.pin,controller,ValueError('primary')))
                with mock.patch.object(h.os,'fsync',side_effect=OSError('fsync failed')):
                    self.assertIsNone(h.watchdog_startup_error({},dict(private=str(private)),guard.pin,controller,ValueError('primary')))
            with (mock.patch.object(h,'validate_descriptor',side_effect=ValueError('original source error')),
                    mock.patch.object(h,'watchdog_startup_error',return_value=None) as publish,
                    self.assertRaisesRegex(ValueError,'original source error')):
                h.watchdog({}, {}, {}, {},123,456)
            publish.assert_called_once()

    def test_arm_uses_exact_source_pinned_descriptor_and_no_stderr_file(self):
        with tempfile.TemporaryDirectory() as d:
            guard,_,_=self.fixture(d);report={};child=guard.child
            with (mock.patch.object(h,'process_start',return_value=456),mock.patch.object(h.subprocess,'Popen',return_value=child) as spawn,
                    mock.patch.object(h,'wait_watchdog_ack',return_value={}) as wait):
                guard.arm(report)
            self.assertEqual(spawn.call_args.kwargs['stderr'],subprocess.DEVNULL)
            self.assertTrue(spawn.call_args.kwargs['close_fds']);self.assertTrue(spawn.call_args.kwargs['start_new_session'])
            self.assertIs(wait.call_args.args[2],report);self.assertEqual(wait.call_args.kwargs['mode'],h.CONFIG_TRIAL)
            guard.pin['identity']={**guard.pin['identity'],'inode':guard.pin['identity']['inode']+1}
            with mock.patch.object(h.subprocess,'Popen') as spawn,self.assertRaisesRegex(ValueError,'descriptor identity differs'):guard.arm({})
            spawn.assert_not_called()

    def cli_startup(self,directory,fault=None):
        p=pathlib.Path(directory);root=p/'bm-rig';(root/'work').mkdir(parents=True)
        profile=dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
            http='http://127.0.0.1:18080',rigRoot=str(root),identity=str(root/'key'),knownHosts=str(root/'known'))
        self.put(p/'profile',json.dumps(profile).encode());self.put(p/'proof',b'{}');build_pin=h.read_file(p/'proof')[1]
        argv=['--phase','trial','--profile',str(p/'profile'),'--build-proof',str(p/'proof'),
            '--build-sha256',build_pin['sha256'],'--out',str(p/'evidence')]
        prior=dict(case='host-peer-controller',phase='prepare',state='closed',complete=True,
            sourceUnchanged=True,inputsUnchanged=True,toolHashes={},inputs=dict(build=build_pin),preparation={})
        pin=self.put(p/'preparation',json.dumps(prior).encode());argv+=['--prepare-proof',pin['path'],'--prepare-sha256',pin['sha256'],'--verify-workload']
        for name,flag,digest in (('before','before','before-sha256'),('wire','wire-clients','wire-sha256')):
            pin=self.put(p/name,b'{}');argv+=['--'+flag,pin['path'],'--'+digest,pin['sha256']]
        events=[];holder={};clock=[0.];publication_failed=[False]
        reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
        trial=mock.Mock();guard=mock.Mock();guard.pending.return_value=dict(stopped=False,recoveryPending=True,disarmed=False)
        guard.disarm.return_value=dict(stopped=True,disarmed=True,exit=0)
        functional=mock.Mock();functional.io=mock.Mock(records=[],bytes=0,extra_bytes=0,deadline=934)
        functional.io.cleanup.return_value=dict(stopped=True)
        def stage(profile,prepared,build,pin,report,save,vm,journal):
            holder['report']=report;report['descriptor']={};return dict(private=str(p/'private'))
        def arm(report):
            clock[0]=34;events.append('ack')
            report['watchdogStartup']=dict(maxSeconds=90,acknowledged=fault!='timeout',elapsedSeconds=34,receipt={'sha256':'a'*64})
            if fault=='timeout':raise TimeoutError('startup timeout')
        def save(path,report):
            if report.get('watchdogArmed') and 'armed-save' not in events:
                events.append('armed-save')
                if fault=='publication' and not publication_failed[0]:
                    publication_failed[0]=True;raise OSError('armed publication failed')
            path.write_text(json.dumps(report))
        def make_reader(*args,**kwargs):
            events.append('reader');self.assertEqual(kwargs['seconds'],900);return reader
        def make_trial(*args):events.append('trial');return trial
        def make_functional(profile,vm,report,*args):
            events.append('functional');report['workload']=dict(patchedWorkloadVerified=True,originalWorkloadRestored=True)
            return functional
        def run(**kwargs):
            events.append('mutation');holder['report'].update(complete=True,originalFileRestored=True,originalServerReady=True,recoveryPending=False)
        trial.run.side_effect=run;guard.arm.side_effect=arm
        with (mock.patch.object(cli.sys,'platform','linux'),mock.patch.object(cli.os,'geteuid',return_value=0,create=True),
              mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'source_pins',return_value={}),
              mock.patch.object(cli,'scale_profile',return_value=root),
              mock.patch.object(cli,'workload_inputs',return_value={}),mock.patch.object(cli,'save_report',side_effect=save),
              mock.patch.object(cli,'target_lock',return_value=contextlib.nullcontext(9)),mock.patch.object(cli,'verify_target_lock'),
              mock.patch.object(cli,'ReadCommands',side_effect=make_reader),mock.patch.object(cli,'BoundedConsole'),
              mock.patch.object(cli,'stage_trial',side_effect=stage),mock.patch.object(cli,'Trial',side_effect=make_trial) as factory,
              mock.patch.object(cli,'FunctionalWorkload',side_effect=make_functional),mock.patch.object(cli,'WatchdogChild',return_value=guard),
              mock.patch.object(cli.time,'monotonic',side_effect=lambda:clock[0]),contextlib.redirect_stdout(io.StringIO())):
            code=cli.main(argv)
        return code,json.loads((p/'evidence/result.json').read_text()),events,trial,guard,factory

    def test_actual_cli_delayed_ack_and_durable_save_precede_budget_creation_and_actions(self):
        with tempfile.TemporaryDirectory() as d:code,report,events,trial,guard,_=self.cli_startup(d)
        self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertEqual(report['watchdogStartup']['elapsedSeconds'],34)
        for later in ('reader','trial','functional','mutation'):
            self.assertLess(events.index('ack'),events.index(later));self.assertLess(events.index('armed-save'),events.index(later))
        self.assertEqual(trial.deadline,934);guard.disarm.assert_called_once()

    def test_actual_cli_timeout_or_ack_publication_failure_keeps_coverage_without_actions(self):
        for fault in ('timeout','publication'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                code,report,events,trial,guard,factory=self.cli_startup(d,fault)
                self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertTrue(report['recoveryPending'])
                self.assertIn('startup timeout' if fault=='timeout' else 'armed publication failed',report['error'])
                self.assertNotIn('reader',events);self.assertNotIn('functional',events);self.assertNotIn('mutation',events)
                factory.assert_not_called();trial.restore.assert_not_called();guard.disarm.assert_not_called();guard.pending.assert_called_once()

    @unittest.skipUnless(os.name=='posix','actual Linux receipt metadata/exclusive fsync; mandatory parent POSIX focus')
    def test_posix_receipt_file_pin_and_exclusive_fsync_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);private=root/'recovery/peer-trial-123';private.mkdir(parents=True)
            guard,controller,ack=self.fixture(private)
            with mock.patch.object(h,'scale_profile',return_value=root):
                receipt=h.watchdog_startup_error({},dict(private=str(private)),guard.pin,controller,ValueError('source error'))
            self.assertEqual(h.file_record(receipt['path'])['mode'],0o600)
            body,pin=h.read_file(receipt['path'],h.WATCHDOG_RECEIPT_BYTES);self.assertEqual(pin,receipt)
            self.assertEqual(h.decode(body)['descriptor']['identity'],guard.pin['identity'])
            with self.assertRaisesRegex(ValueError,'source error'):self.wait(guard,controller,{},clock=lambda:0)


class FunctionalFixtures:
    def functional(self,d):
        from test_scale_state import ReadOnlyVM
        p=pathlib.Path(d);_,profile,_=fixture(d);profile['purpose']='synthetic peer trial'
        class VM(ReadOnlyVM):
            def read(self,label,command):
                if command!='cat /etc/bm/state/wanbind-rig_clients.json':raise AssertionError(command)
                rows=self.inventory['assignments']
                value=dict(schema=1,sticky={r['mac']:r['wan'] for r in rows},
                    held={},assignedAt={r['mac']:1 for r in rows})
                return json.dumps(value).encode()
        vm=VM(p);vm.kernel['boot']=BOOT+'\n';vm.ssh=['fixture-ssh']
        import ipaddress
        for n,row in enumerate(vm.inventory['assignments'],1):
            address=str(ipaddress.IPv4Address('10.10.0.99')+n)
            vm.kernel['rules']=vm.kernel['rules'].replace(f'{row["pref"]}: from {row["ip"]} lookup ',
                f'{row["pref"]}: from {address} lookup ')
            row.update(ip=address,mac=f'02:42:39:00:{n//256:02x}:{n%256:02x}',assignedAt=1)
        reference=h.ReferenceState(vm,500,1000).read('saved')
        wire=dict(complete=True,ssh='127.0.0.1:2222',requested=1000,acknowledged=1000,
            guestBootId=BOOT,lan='10.10.0.1/21',clients=[dict(mac=r['mac'],ip=r['ip'],offer=r['ip'],
                state='bound',xid=n,leaseSeconds=3600,serverMac='52:54:00:00:00:01')
                for n,r in enumerate(reference['inventory']['assignments'])])
        wire_pin=h.read_file(put(p/'wire.json',json.dumps(wire).encode())['path'])[1]
        report=dict(activePeer=dict(pid=55,start='123'))
        w=h.FunctionalWorkload(profile,vm,report,mock.Mock(),mock.Mock(bytes=0),9,reference,wire_pin)
        assert w.reader.compact is True
        w.vm=vm;w.reader=h.ReferenceState(vm,500,1000,compact=True)
        w.trial=mock.Mock(descriptor=dict(guestBootId=BOOT));w.trial.capture.identity.return_value=report['activePeer']
        return w,vm,reference,wire


class ColdWorkloadTests(FunctionalFixtures,unittest.TestCase):
    def versioned_cold(self,d,*,completed=True,configured=False,cycles=1,traffic_rates=False):
        """Actual full raw pages/kernel, current ACK and 2000 source/token records."""
        from cold_boot import restored_proof,traffic_proof,sticky_proof,forwarding_proof
        from test_topology_owned_boot import full_forwarding
        from test_mapping_policy import swap_clients
        if configured:
            w,_,_,wire=FunctionalProofTests.configured(self,d)
            before=copy.deepcopy(w.baseline);context=w.mapping_policy
        else:
            w,_,before,wire=self.functional(d);context=h.strict_context()
        before=copy.deepcopy(before)
        for row in before['inventory']['sessions']:row.update(rxBps=0,txBps=0)
        directory=pathlib.Path(d)/'after-flow-cold'
        cold=dict(case='cold-boots',trafficClosureVersion=1,children=[],runs=[],cycles=[],
            complete=completed,restored=True,inputsUnchanged=True,requestedCycles=cycles,
            requestedLoad=dict(wan=500,lan=1000))
        if configured:cold.update(mappingPolicy=context,mappingPolicyWitness=before['mappingPolicyWitness'])
        basic=lambda record:{key:record[key] for key in ('path','sha256')}
        def raw(label,body):
            name=f'{len(cold["runs"]):04d}-'+label
            record=put(directory/(name+'.stdout'),body.encode());err=put(directory/(name+'.stderr'),b'')
            cold['runs'].append(dict(label=label,file=name,exit=0,
                stdoutSha256=record['sha256'],stderrSha256=err['sha256']))
            return basic(record)
        def phase(label,state,ackname):
            ready_state=copy.deepcopy(state)
            ready=basic(put(directory/(label+'-ready-state.json'),json.dumps(ready_state).encode()))
            if traffic_rates:
                for index,row in enumerate(state['inventory']['sessions']):
                    row.update(rxBps=row['rxBps']+index/2,txBps=row['txBps']+index/3)
            final=basic(put(directory/(label+'-after-flows-state.json'),json.dumps(state).encode()))
            for key in h.SNAPSHOTS:raw(label+'-after-flows-'+key,state['snapshot'][key])
            for field,count in (('sessions',500),('assignments',1000)):
                for offset in range(0,count,500):
                    raw(label+'-after-flows-'+field+'-'+str(offset),json.dumps(dict(total=count,offset=offset,
                        limit=500,capped=offset+500<count,read=True,complete=True,
                        **{field:state['inventory'][field][offset:offset+500],
                           'filtered' if field=='sessions' else 'filteredCount':count})))
            cache=dict(schema=1,sticky={row['mac']:row['wan'] for row in state['inventory']['assignments']},
                       assignedAt={row['mac']:1 for row in state['inventory']['assignments']},held={})
            sticky=raw(label+'-sticky-after-flows',json.dumps(cache))
            boot=raw(label+'-closing-boot',state['snapshot']['boot'])
            ack=basic(put(directory/ackname,json.dumps(dict(wire,guestBootId=state['snapshot']['boot'].strip())).encode()))
            forwarding=full_forwarding(ready_state,ack)
            flow=put(directory/label/'raw.json',json.dumps(forwarding).encode())
            child=dict(label=label,complete=True,exit=0,rawSha256=flow['sha256'],readyState=ready,state=final,
                stickyRaw=sticky,stickyProof=sticky_proof(cache,state['inventory']),bootRaw=boot,
                trafficProof=traffic_proof(ready_state,state,mapping_policy=context),forwardingProof=forwarding_proof(forwarding,ready_state,ack),
                plan=dict(case='forwarding',target=dict(name='bm-scale-s500'),requestedLoad=dict(wanInterfaces=500,lanClientIps=1000)))
            if configured:child.update(mappingPolicy=context,mappingPolicyWitness=state['mappingPolicyWitness'])
            cold['children'].append(child);return child,ack
        initial,ack=phase('forwarding-before',before,'initial-ack.json')
        cold.update(initialState=initial['state'],wireSha256=ack['sha256'])
        previous=before
        for number in range(1,(cycles if completed else 1)+1):
            after=copy.deepcopy(previous);after['snapshot']['boot']=f'{number:08x}-bbbb-cccc-dddd-eeeeeeeeeeee\n'
            if configured:swap_clients(after)
            label='forwarding-cycle-'+str(number) if completed else 'forwarding-recovered'
            child,ack=phase(label,after,('cycle-'+str(number)+'-dhcp-after.json') if completed else 'recovery-dhcp.json')
            proof=restored_proof(previous,after,mapping_policy=context)
            final=basic(put(directory/('cycle-'+str(number)+'-final-state.json' if completed else 'recovery-final-state.json'),json.dumps(after).encode()))
            if completed:
                cold['cycles'].append(dict(cycle=number,complete=True,poweredOff=True,newQemu=True,dhcpRenewed=1000,
                    guestBootId=proof['guestBootId'],proof=proof,finalState=final,wireProof=ack,
                    backup=dict(sourceUnchanged=True,noOpeners=True),watchdogFired=False,watchdogExited=True))
            else:cold.update(error='retained original cold failure',recoveryProof=proof,recoveryState=final,recoveryWireProof=ack)
            previous=after
        return cold,dict(path=str(directory/'result.json')),context

    @unittest.skipUnless(os.name=='posix','POSIX exact file metadata; mandatory cold rate/after-flow consumer')
    def test_versioned_consumer_accepts_numeric_rate_changes_but_refuses_unread_linked_rates(self):
        for configured in (False,True):
            with self.subTest(configured=configured),tempfile.TemporaryDirectory() as d:
                cold,pin,context=self.versioned_cold(d,configured=configured,traffic_rates=True)
                options=dict(mapping_policy_context=context) if configured else {}
                result=h.completed_cold_witness(cold,pin,**options)
                self.assertTrue(result['afterFlowsVerified']);self.assertEqual(result['trafficProof']['movedClients'],[])
                child=cold['children'][-1];path=pathlib.Path(child['state']['path']);value=json.loads(path.read_text())
                value['inventory']['sessions'][0]['rxBps']=None
                body=json.dumps(value).encode();path.write_bytes(body);child['state']['sha256']=sha(body)
                row=next(row for row in cold['runs'] if row['label']==child['label']+'-after-flows-sessions-0')
                path=pathlib.Path(pin['path']).parent/(row['file']+'.stdout');page=json.loads(path.read_text())
                page['sessions'][0]['rxBps']=None;body=json.dumps(page).encode();path.write_bytes(body);row['stdoutSha256']=sha(body)
                with self.assertRaisesRegex(ValueError,'WAN rate unread/invalid'):
                    h.completed_cold_witness(cold,pin,**options)

    @unittest.skipUnless(os.name=='posix','POSIX exact file metadata; mandatory cold after-flow consumer')
    def test_versioned_strict_and_configured_cold_consumer_rebuilds_full_after_flow_and_sticky(self):
        for configured in (False,True):
            for completed in (False,True):
                with self.subTest(configured=configured,completed=completed),tempfile.TemporaryDirectory() as d:
                    cold,pin,context=self.versioned_cold(d,completed=completed,configured=configured)
                    original=copy.deepcopy(cold);loader=h.completed_cold_witness if completed else h.restored_cold_witness
                    result=loader(cold,pin,**(dict(mapping_policy_context=context) if configured else {}))
                    self.assertTrue(result['afterFlowsVerified']);self.assertEqual(result['trafficClosureVersion'],1)
                    self.assertEqual(result['trafficProof']['movedClients'],[])
                    self.assertEqual(result['stickyProof']['activeChoices'],1000)
                    self.assertEqual(cold,original)
                    if not completed:self.assertIn('failed cold remains failed',result['qualification'])

    @unittest.skipUnless(os.name=='posix','POSIX exact file metadata; mandatory cold after-flow consumer')
    def test_three_cycle_versioned_cold_requires_each_actual_after_flow_closure(self):
        with tempfile.TemporaryDirectory() as d:
            cold,pin,_=self.versioned_cold(d,cycles=3)
            result=h.completed_cold_witness(cold,pin);self.assertTrue(result['afterFlowsVerified'])
            self.assertEqual(result['guestBootId'],'00000003-bbbb-cccc-dddd-eeeeeeeeeeee')
            for child in cold['children']:
                saved=child.pop('stickyRaw')
                with self.subTest(phase=child['label']),self.assertRaises(ValueError):h.completed_cold_witness(cold,pin)
                child['stickyRaw']=saved

    @unittest.skipUnless(os.name=='posix','POSIX exact file metadata; mandatory cold after-flow consumer')
    def test_versioned_cold_missing_changed_or_relinked_after_flow_evidence_never_falls_back(self):
        for fault in ('state-hash','state-path','raw-state','sticky-pin','sticky-body','boot','source','token','wire','phase-proof'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                cold,pin,_=self.versioned_cold(d);child=cold['children'][-1];directory=pathlib.Path(pin['path']).parent
                if fault=='state-hash':child['state']['sha256']='0'*64
                elif fault=='state-path':child['state']=copy.deepcopy(child['readyState'])
                elif fault=='raw-state':
                    row=next(row for row in cold['runs'] if row['label']==child['label']+'-after-flows-rules')
                    path=directory/(row['file']+'.stdout');body=path.read_bytes()+b'123: from all lookup 123\n'
                    path.write_bytes(body);row['stdoutSha256']=sha(body)
                elif fault=='sticky-pin':child.pop('stickyRaw')
                elif fault in ('sticky-body','boot'):
                    key='stickyRaw' if fault=='sticky-body' else 'bootRaw';path=pathlib.Path(child[key]['path'])
                    if fault=='sticky-body':
                        value=json.loads(path.read_text());value['held'][next(iter(value['sticky']))]=True;body=json.dumps(value).encode()
                    else:body=(BOOT+'\n').encode()
                    path.write_bytes(body);child[key]['sha256']=sha(body)
                    row=next(row for row in cold['runs'] if directory/(row['file']+'.stdout')==path);row['stdoutSha256']=sha(body)
                elif fault in ('source','token'):
                    path=directory/child['label']/'raw.json';value=json.loads(path.read_text())
                    value['observed'][-1]['source'][0]='192.0.2.1' if fault=='source' else value['observed'][-1]['source'][0]
                    if fault=='token':value['observed'][-1]['token']='00'*25
                    body=json.dumps(value).encode();path.write_bytes(body);child['rawSha256']=sha(body)
                elif fault=='wire':cold['cycles'][-1]['wireProof']['sha256']='0'*64
                else:child['trafficProof']['remapAllowed']=True
                with self.assertRaises(ValueError):h.completed_cold_witness(cold,pin)
                if fault!='wire':
                    with self.assertRaises(ValueError):
                        h.cold_forward_witness(cold,pin,child['label'],cold['cycles'][-1]['guestBootId'])

    def test_after_flow_contract_partial_or_wrong_version_refuses_before_state_reads(self):
        for cold in (dict(trafficClosureVersion=True),dict(trafficClosureVersion=2),
                     dict(children=[dict(stickyRaw={})])):
            with (self.subTest(cold=cold),mock.patch.object(h,'read_file',side_effect=AssertionError('legacy fallback read')),
                  self.assertRaises(ValueError)):
                h.completed_cold_witness(cold,dict(path='/never-read'))

    def configured_cold(self,d,completed):
        from test_mapping_policy import swap_clients
        from cold_boot import restored_proof,traffic_proof
        w,_,_,_=FunctionalProofTests.configured(self,d)
        before=copy.deepcopy(w.baseline)
        for row in before['inventory']['sessions']:row.update(rxBps=0,txBps=0)
        after=copy.deepcopy(before)
        after['snapshot']['boot']='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee\n';swap_clients(after)
        directory=pathlib.Path(d)/'configured-cold';label='forwarding-cycle-1' if completed else 'forwarding-recovered'
        cold=dict(mappingPolicy=w.mapping_policy,mappingPolicyWitness=before['mappingPolicyWitness'],
                  children=[],runs=[],complete=completed,restored=True,requestedCycles=1)
        def phase(name,state):
            ready=put(directory/(name+'-ready-state.json'),json.dumps(state).encode())
            final=put(directory/(name+'-after-flows-state.json'),json.dumps(state).encode())
            raw=dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',guestBootId=state['snapshot']['boot'].strip(),
                     clients=1000,errors=[],results=[dict(exit=0)]*1000,observed=[{}]*2000,selected=state['inventory']['assignments'])
            forwarding=put(directory/name/'raw.json',json.dumps(raw).encode())
            child=dict(label=name,complete=True,exit=0,rawSha256=forwarding['sha256'],
                plan=dict(case='forwarding',target=dict(name='bm-scale-s500'),requestedLoad=dict(wanInterfaces=500,lanClientIps=1000)),
                mappingPolicy=w.mapping_policy,mappingPolicyWitness=state['mappingPolicyWitness'],
                readyState={k:ready[k] for k in ('path','sha256')},state={k:final[k] for k in ('path','sha256')},
                trafficProof=traffic_proof(state,state,mapping_policy=w.mapping_policy))
            cold['children'].append(child);return child
        initial=phase('forwarding-before',before);phase(label,after);cold['initialState']=initial['state']
        proof=restored_proof(before,after,mapping_policy=w.mapping_policy)
        final=put(directory/('cycle-1-final-state.json' if completed else 'recovery-final-state.json'),json.dumps(after).encode())
        final={k:final[k] for k in ('path','sha256')}
        if completed:cold['cycles']=[dict(cycle=1,complete=True,guestBootId=proof['guestBootId'],proof=proof,finalState=final)]
        else:cold.update(error='retained failure',recoveryProof=proof,recoveryState=final)
        prefix='cycle-1-restored-0' if completed else 'recovery-state-0';file='0000-'+prefix+'-boot'
        boot=put(directory/(file+'.stdout'),after['snapshot']['boot'].encode())
        cold['runs']=[dict(label=prefix+'-boot',file=file,exit=0,stdoutSha256=boot['sha256'])]
        return w,cold,dict(path=str(directory/'result.json'))

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata; mandatory configured-policy full gate')
    def test_configured_cold_closure_rebuilds_outage_and_fixed_traffic_without_rewriting_verdict(self):
        for completed in (False,True):
            with self.subTest(completed=completed),tempfile.TemporaryDirectory() as d:
                w,cold,pin=self.configured_cold(d,completed);original=copy.deepcopy(cold)
                loader=h.completed_cold_witness if completed else h.restored_cold_witness
                result=loader(cold,pin,mapping_policy_context=w.mapping_policy)
                self.assertEqual(len(result['strictProof']['kernelProof']['movedClients']),2)
                self.assertEqual(cold,original);self.assertEqual(result['mappingPolicy'],w.mapping_policy)
                self.assertFalse(result['afterFlowsVerified'])
                if not completed:self.assertIn('failed cold remains failed',result['qualification'])
                with self.assertRaises(ValueError):loader(cold,pin)

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata; mandatory configured-policy full gate')
    def test_configured_cold_closure_refuses_changed_phase_raw_boot_or_unsealed_context(self):
        for change in ('selected','state-hash','raw-boot','context','phase-proof'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as d:
                w,cold,pin=self.configured_cold(d,True);child=cold['children'][-1]
                if change=='selected':
                    path=pathlib.Path(pin['path']).parent/child['label']/'raw.json';raw=json.loads(path.read_text())
                    raw['selected'][0]['wan']=raw['selected'][1]['wan'];path.write_text(json.dumps(raw));child['rawSha256']=sha(path.read_bytes())
                elif change=='state-hash':child['state']['sha256']='0'*64
                elif change=='raw-boot':pathlib.Path(pin['path']).parent.joinpath(cold['runs'][0]['file']+'.stdout').write_text(BOOT)
                elif change=='context':cold.pop('mappingPolicy')
                else:child['trafficProof']['remapAllowed']=True
                with self.assertRaises(ValueError):h.completed_cold_witness(cold,pin,mapping_policy_context=w.mapping_policy)

    def failed_witness(self,d):
        w,vm,before,wire=self.functional(d);after=copy.deepcopy(before)
        guest='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee';after['snapshot']['boot']=guest+'\n'
        directory=pathlib.Path(d)/'closed-cold';runs=[]
        for prefix,value in (('initial-0',before),('recovery-state-0',after)):
            values={**value['snapshot']}
            for field,count in (('sessions',500),('assignments',1000)):
                for offset in range(0,count,500):
                    values[field+'-'+str(offset)]=json.dumps(dict(total=count,offset=offset,limit=500,capped=offset+500<count,
                        read=True,complete=True,**{field:value['inventory'][field][offset:offset+500],
                            'filtered' if field=='sessions' else 'filteredCount':count}))
            for suffix,body in values.items():
                label=prefix+'-'+suffix;file=f'{len(runs):04d}-'+label;pin=put(directory/(file+'.stdout'),body.encode())
                runs.append(dict(label=label,file=file,exit=0,stdoutSha256=pin['sha256']))
        wire={**wire,'guestBootId':guest};ack=put(directory/'recovery-dhcp.json',json.dumps(wire).encode())
        raw=dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',guestBootId=guest,clients=1000,errors=[],
            results=[dict(exit=0)]*1000,selected=after['inventory']['assignments'],observed=[{}]*2000,
            dhcpEvidence=dict(path=ack['path'],sha256=ack['sha256']))
        forward=put(directory/'forwarding-recovered/raw.json',json.dumps(raw).encode())
        cold=dict(complete=False,restored=True,error='preserved cold failure',runs=runs,children=[dict(label='forwarding-recovered',
            complete=True,exit=0,rawSha256=forward['sha256'],plan=dict(case='forwarding',target=dict(name='bm-scale-s500'),
            requestedLoad=dict(wanInterfaces=500,lanClientIps=1000)))])
        return w,before,after,cold,dict(path=str(directory/'result.json')),raw,ack

    def test_failed_cold_restoration_reconstructs_raw_strict_proof_without_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            _,before,after,cold,pin,_,_=self.failed_witness(d);original=copy.deepcopy(cold)
            proof=h.restored_cold_witness(cold,pin)
            self.assertEqual(proof['guestBootId'],after['snapshot']['boot'].strip())
            self.assertEqual(proof['strictProof']['kernelProof']['movedClients'],[]);self.assertEqual(cold,original)
            self.assertIn('failed cold remains failed',proof['qualification'])
            self.assertFalse(proof['afterFlowsVerified'])

    def test_failed_cold_restoration_hash_unread_or_failed_forwarding_is_terminal(self):
        for change in ('raw-hash','missing-current-boot','failed-flow','stale-ack','foreign-rule'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as d:
                _,_,_,cold,pin,raw,ack=self.failed_witness(d)
                if change=='raw-hash':cold['runs'][0]['stdoutSha256']='0'*64
                if change=='missing-current-boot':cold['runs']=[r for r in cold['runs'] if r['label']!='recovery-state-0-boot']
                if change=='failed-flow':cold['children'][0]['complete']=False
                if change=='stale-ack':pathlib.Path(ack['path']).write_bytes(b'{}')
                if change=='foreign-rule':
                    row=next(r for r in cold['runs'] if r['label']=='recovery-state-0-rules')
                    path=pathlib.Path(pin['path']).parent/(row['file']+'.stdout')
                    body=path.read_bytes()+b'123: from all lookup 123\n';path.write_bytes(body);row['stdoutSha256']=sha(body)
                with self.assertRaises(ValueError):h.restored_cold_witness(cold,pin)

    def test_composition_borrows_same_lease_and_keeps_initial_mapping_after_new_boot(self):
        self.composition(h.MODULE_TRIAL)

    def test_config_composition_borrows_same_lease_and_preserves_strict_cold_proofs(self):
        self.composition(h.CONFIG_TRIAL)

    def test_new_composed_cold_cannot_upgrade_a_legacy_preparation_child(self):
        self.composition(h.CONFIG_TRIAL,legacy=True)

    def composition(self,mode,*,legacy=False):
        with tempfile.TemporaryDirectory() as d:
            w,_,after,cold,pin,_,ack=self.failed_witness(d);w.__class__=h.ColdFunctionalWorkload;w.cycles=3
            w.baseline=copy.deepcopy(w.reference)
            w.report['inputs']=dict(profile=dict(path='/pinned/profile',sha256='a'*64));w.io.deadline=time.monotonic()+2400
            w.report['trialMode']=mode;w.trial.descriptor['trialMode']=mode
            guest=after['snapshot']['boot'].strip();w.trial.descriptor.update(coldFlowArgv=[])
            witness=dict(guestBootId=guest,afterFlowsVerified=True,
                forwardingRaw=h.read_file(pathlib.Path(pin['path']).parent/'forwarding-recovered/raw.json')[1])
            def controller(argv,**options):
                self.assertEqual(w.report['trialMode'],mode)
                self.assertTrue(w.report['workload']['patched']['complete'])
                self.assertEqual(w.report['workload']['patched']['kernelProof']['movedClients'],[])
                self.assertEqual(options['lock_descriptor'],9);self.assertEqual(options['transition'],w.trial.cold_transition)
                self.assertEqual(options['deadline'],w.io.deadline-600);self.assertEqual(options['recovery_deadline'],w.io.deadline)
                target=pathlib.Path(argv[argv.index('--out')+1]);target.mkdir()
                wire=json.loads(pathlib.Path(ack['path']).read_text());newack=put(target/'cycle-3-dhcp-after.json',json.dumps(wire).encode())
                raw=json.loads(pathlib.Path(witness['forwardingRaw']['path']).read_text());raw['dhcpEvidence']=dict(path=newack['path'],sha256=newack['sha256'])
                witness['forwardingRaw']=put(target/'forwarding-cycle-3/raw.json',json.dumps(raw).encode())
                result=dict(case='cold-boots',target='bm-scale-s500',ssh='127.0.0.1:2222',
                    requestedCycles=3,trafficClosureVersion=1,requestedLoad=dict(wan=500,lan=1000),profileSha256='a'*64,
                    inputsUnchanged=True,complete=True,restored=True)
                if legacy:result.pop('trafficClosureVersion')
                put(target/'result.json',json.dumps(result).encode())
                return 0
            with mock.patch.object(h.runpy,'run_path',return_value={'main':controller}),mock.patch.object(h,'completed_cold_witness',return_value=witness):
                if legacy:
                    with self.assertRaisesRegex(ValueError,'new composed cold lacks after-flow closure contract'):w.patched()
                else:w.patched()
            if legacy:
                self.assertFalse(w.report['workload']['patchedWorkloadVerified']);self.assertFalse(hasattr(w,'guest_boot'))
                return
            self.assertTrue(w.report['workload']['patchedWorkloadVerified']);self.assertEqual(w.guest_boot,guest)
            self.assertEqual(w.proof(w.reference,after)['movedClients'],[])
            corrupt=copy.deepcopy(after);corrupt['inventory']['assignments'][0]['table']+=1
            with self.assertRaises(ValueError):w.proof(w.reference,corrupt)
            self.assertEqual(w.report['coldWorkloadWire']['path'],str(pathlib.Path(d)/'patched-cold/cycle-3-dhcp-after.json'))

    def test_invalid_patched_baseline_prevents_cold_controller_start(self):
        with tempfile.TemporaryDirectory() as d:
            w,_,before,_=self.functional(d);w.__class__=h.ColdFunctionalWorkload;w.cycles=3
            w.baseline=before
            with (mock.patch.object(w,'state',side_effect=ValueError('immutable mapping differs')) as state,
                    mock.patch.object(h.runpy,'run_path') as controller):
                with self.assertRaisesRegex(ValueError,'immutable mapping differs'):w.patched()
                state.assert_called_once_with('patched',before,150)
                controller.assert_not_called()
            self.assertNotIn('coldTrial',w.report)
            self.assertFalse(w.report['workload']['patchedWorkloadVerified'])


class FunctionalProofTests(FunctionalFixtures,unittest.TestCase):
    def configured(self,d,remap=True):
        from test_mapping_policy import policy_inputs
        w,vm,reference,wire=self.functional(d);info,vm.manual_bindings,_=policy_inputs(remap)
        vm.info['wanbind']=info;config=reference['snapshot']['config']
        witness=h.capture_witness(json.dumps(info),json.dumps(vm.manual_bindings),config,config)
        context=h.validate_witness(witness)
        w.mapping_policy=context;w.report.update(mappingPolicy=context,mappingPolicyWitness=witness)
        w.trial.descriptor.update(mappingPolicy=context,mappingPolicyWitness=witness)
        w.reader=h.ReferenceState(vm,500,1000,compact=True,mapping_policy='configured',mapping_policy_context=context)
        w.baseline=w.state('before',reference,60)
        return w,vm,reference,wire

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata; mandatory configured-policy full gate')
    def test_configured_host_outage_uses_actual_current_kernel_mapping_and_sticky(self):
        from test_mapping_policy import swap_clients
        with tempfile.TemporaryDirectory() as d:
            w,vm,_,_=self.configured(d)
            swap_clients(dict(snapshot=vm.kernel,inventory=vm.inventory))
            ready=w.state('patched',w.baseline,150)
            proof=w.report['workload']['patched']['kernelProof']
            self.assertEqual(len(proof['movedClients']),2);self.assertTrue(proof['remapAllowed'])
            self.assertEqual(w.report['workload']['patched']['comparison'],'cross-outage')
            self.assertEqual(w.ready['patched'][0],ready);self.assertIn('stickyProof',w.report['workload']['patched'])
            self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
            with self.assertRaisesRegex(ValueError,'ready-phase'):
                w.proof(w.baseline,ready)

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata; mandatory configured-policy full gate')
    def test_configured_host_remap_false_and_tampered_seal_fail_without_waiting(self):
        from test_mapping_policy import swap_clients
        for field in ('remap-false','seal'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                w,vm,_,_=self.configured(d,remap=field!='remap-false')
                if field=='seal':w.report['mappingPolicy']['allocationPolicy']['remap']=False
                else:swap_clients(dict(snapshot=vm.kernel,inventory=vm.inventory))
                with mock.patch.object(h.time,'sleep') as sleep:
                    with self.assertRaises(ValueError):w.state('patched',w.baseline,150)
                sleep.assert_not_called();self.assertFalse(w.report['workload']['patchedWorkloadVerified'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_short_cohort_retries_whole_read_then_requires_full_kernel_and_sticky(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);vm.pages.clear()
            vm.inventory=copy.deepcopy(before['inventory'])
            vm.inventory['assignments']=vm.inventory['assignments'][:696]
            for row in vm.inventory['assignments'][:400]:row['wanStatus']='error'
            def settled(delay):
                self.assertLessEqual(delay,3)
                vm.inventory=copy.deepcopy(before['inventory'])
            with mock.patch.object(h.time,'sleep',side_effect=settled):
                after=w.state('patched',before,150)
            row=w.report['workload']['patched']
            self.assertEqual(vm.pages,[('sessions',0),('assignments',0),('assignments',500)]*2)
            self.assertEqual(after['inventory'],before['inventory'])
            self.assertEqual(row['observations'][0]['cohort'],dict(expected=1000,observed=696,
                fullyPaginated=True,baselineMappingUnchanged=True,workloadComplete=False))
            self.assertFalse((vm.out/'patched-0-state.json').exists())
            self.assertTrue(row['complete']);self.assertEqual(row['kernelProof']['wanCount'],500)
            self.assertEqual(row['kernelProof']['lanCount'],1000);self.assertEqual(row['kernelProof']['movedClients'],[])
            self.assertIn('stickyProof',row);self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
            self.assertGreaterEqual(w.trial.guard.call_count,4)

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_total_drift_retries_whole_read_and_requires_full_kernel_sticky_and_flow_phase(self):
        from test_scale_state import canonical_assignment_drift
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);vm.pages.clear();canonical_assignment_drift(vm)
            def settled(delay):
                self.assertLessEqual(delay,3);vm.adjust=lambda field,offset,page:page
            with mock.patch.object(h.time,'sleep',side_effect=settled):after=w.state('original',before,150)
            row=w.report['workload']['original'];obs=row['observations'][0]
            self.assertEqual(obs['pageDrift']['pageTotals'],[1000,906]);self.assertNotIn('cohort',obs)
            self.assertFalse(obs['pageDrift']['fullyPaginated']);self.assertFalse(obs['pageDrift']['workloadComplete'])
            self.assertFalse((vm.out/'original-0-state.json').exists())
            self.assertEqual(after['inventory'],before['inventory'])
            self.assertEqual(vm.pages,[('sessions',0),('assignments',0),('assignments',500)]*2)
            self.assertEqual(row['kernelProof']['wanCount'],500);self.assertEqual(row['kernelProof']['lanCount'],1000)
            self.assertEqual(row['kernelProof']['movedClients'],[]);self.assertIn('stickyProof',row)
            self.assertFalse(w.report['workload']['originalWorkloadRestored'])
            self.assertGreaterEqual(w.trial.guard.call_count,4)

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_permanent_total_drift_times_out_with_existing_reserve_and_cleanup(self):
        from test_scale_state import canonical_assignment_drift
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);canonical_assignment_drift(vm)
            clock=[100.0];w.io.deadline=100+h.ROLLBACK_RESERVE+6
            with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),
                  mock.patch.object(h.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay))):
                with self.assertRaisesRegex(TimeoutError,'bounded full workload readiness'):w.state('patched',before,150)
            row=w.report['workload']['patched'];self.assertFalse(row['complete'])
            self.assertEqual(len(row['observations']),2);self.assertEqual(w.io.phase_deadline,106)
            self.assertEqual(w.io.deadline-clock[0],h.ROLLBACK_RESERVE)
            self.assertTrue(all(not obs['pageDrift']['fullyPaginated'] for obs in row['observations']))
            self.assertNotIn('kernelProof',row);self.assertNotIn('stickyProof',row)
            self.assertFalse(w.report['workload']['patchedWorkloadVerified']);self.assertTrue(w.io.cleanup()['stopped'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_total_drift_rejects_corruption_and_peer_generation_before_retry(self):
        from test_scale_state import canonical_assignment_drift
        for change in ('pref','peer','boot','config'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as d:
                w,vm,before,_=self.functional(d)
                vm.kernel['config']=before['snapshot']['config']
                canonical_assignment_drift(vm);previous=vm.adjust
                def corrupt(field,offset,page):
                    result=previous(field,offset,page)
                    if field=='assignments' and offset==500:
                        if change=='pref':result['assignments'][-1]['pref']+=1
                        elif change=='peer':w.trial.capture.identity.return_value=dict(pid=56,start='124')
                        else:vm.kernel[change]+='changed\n'
                    return result
                vm.adjust=corrupt
                with mock.patch.object(h.time,'sleep') as sleep:
                    with self.assertRaises(ValueError):w.state('patched',before,150)
                sleep.assert_not_called();self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
                self.assertTrue(w.io.cleanup()['stopped'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_original_total_drift_timeout_preserves_primary_and_never_starts_flows(self):
        from test_scale_state import canonical_assignment_drift
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);w.baseline=before;canonical_assignment_drift(vm)
            w.report.update(error='primary activation failure',originalFileRestored=True,originalServerReady=True)
            clock=[100.0];w.io.deadline=106
            with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),
                  mock.patch.object(h.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),
                  mock.patch.object(w,'flows') as flows):w.original()
            self.assertEqual(w.report['error'],'primary activation failure');self.assertTrue(w.report['originalServerReady'])
            self.assertFalse(w.report['workload']['originalWorkloadRestored']);self.assertTrue(w.report['workload']['pending'])
            self.assertIn('bounded full workload readiness',w.report['workload']['originalWorkloadError'])
            flows.assert_not_called();self.assertTrue(w.io.cleanup()['stopped'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_total_drift_late_complete_read_still_cannot_claim_readiness(self):
        from test_scale_state import canonical_assignment_drift
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);canonical_assignment_drift(vm)
            clock=[100.0];w.io.deadline=100+h.ROLLBACK_RESERVE+6
            def settled(delay):
                clock[0]+=delay
                def late(field,offset,page):
                    if field=='assignments' and offset==500:clock[0]=106
                    return page
                vm.adjust=late
            with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),
                  mock.patch.object(h.time,'sleep',side_effect=settled)):
                with self.assertRaisesRegex(TimeoutError,'full state read exceeded phase deadline'):w.state('patched',before,150)
            row=w.report['workload']['patched'];self.assertFalse(row['complete']);self.assertIsNotNone(row['state'])
            self.assertEqual(len(row['observations']),1);self.assertNotIn('kernelProof',row)
            self.assertFalse(w.report['workload']['patchedWorkloadVerified']);self.assertTrue(w.io.cleanup()['stopped'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and closed cold-witness loader; mandatory in full POSIX gate')
    def test_total_drift_uses_qualified_cold_boot_without_rebasing_old_reference(self):
        from test_scale_state import canonical_assignment_drift
        for foreign in (False,True):
            with self.subTest(foreign=foreign),tempfile.TemporaryDirectory() as d:
                w,before,after,cold,pin,_,ack=ColdWorkloadTests().failed_witness(d)
                witness=h.restored_cold_witness(cold,pin)
                w.__class__=h.ColdFunctionalWorkload;w.baseline=before
                # This is the existing closed-cold qualification seam; no boot
                # observed from the drifting pages can update its expectation.
                w.guest_boot=witness['guestBootId'];w.wire_pin=h.read_file(ack['path'])[1]
                vm=w.vm;vm.kernel['boot']=after['snapshot']['boot']
                canonical_assignment_drift(vm)
                if foreign:vm.kernel['boot']='11111111-bbbb-cccc-dddd-eeeeeeeeeeee\n'
                def settled(delay):vm.adjust=lambda field,offset,page:page
                with mock.patch.object(h.time,'sleep',side_effect=settled) as sleep:
                    if foreign:
                        with self.assertRaisesRegex(ValueError,'current workload boot/config'):w.state('original',before,150)
                        sleep.assert_not_called()
                    else:
                        result=w.state('original',before,150)
                        self.assertEqual(result['snapshot']['boot'].strip(),witness['guestBootId'])
                        self.assertEqual(w.report['workload']['original']['kernelProof']['movedClients'],[])
                        self.assertIn('stickyProof',w.report['workload']['original'])
                        self.assertEqual(sleep.call_count,1)
                self.assertEqual(before['snapshot']['boot'],BOOT+'\n')
                self.assertNotEqual(before['snapshot']['boot'].strip(),w.guest_boot)
                self.assertFalse(w.report['workload']['originalWorkloadRestored'])
                self.assertTrue(w.io.cleanup()['stopped'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_permanent_short_cohort_times_out_with_existing_host_reserve_and_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);vm.pages.clear()
            vm.inventory['assignments']=vm.inventory['assignments'][:696]
            clock=[100.0];w.io.deadline=100+h.ROLLBACK_RESERVE+6
            def advance(delay):clock[0]+=delay
            with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),
                  mock.patch.object(h.time,'sleep',side_effect=advance)):
                with self.assertRaisesRegex(TimeoutError,'bounded full workload readiness'):
                    w.state('patched',before,150)
            self.assertEqual(w.io.phase_deadline,106);self.assertEqual(w.io.deadline-clock[0],h.ROLLBACK_RESERVE)
            row=w.report['workload']['patched'];self.assertFalse(row['complete'])
            self.assertEqual(len(row['observations']),2)
            self.assertTrue(all(obs['cohort']['observed']==696 for obs in row['observations']))
            self.assertNotIn('kernelProof',row);self.assertNotIn('stickyProof',row)
            self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
            self.assertTrue(w.report['workload']['pending']);self.assertEqual(vm.pages,[('sessions',0),('assignments',0),('assignments',500)]*2)
            cleanup=w.io.cleanup();self.assertTrue(cleanup['stopped']);self.assertIsNone(w.io.child)

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_short_cohort_invalid_mapping_is_hard_failure_and_never_sleeps(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d)
            vm.inventory['assignments']=vm.inventory['assignments'][:696]
            vm.inventory['assignments'][-1]['pref']+=1
            with mock.patch.object(h.time,'sleep') as sleep:
                with self.assertRaisesRegex(ValueError,'client schema/identity/mapping changed'):
                    w.state('patched',before,150)
            sleep.assert_not_called();row=w.report['workload']['patched']
            self.assertEqual(row['observations'],[]);self.assertIsNone(row['state'])
            self.assertFalse(row['complete']);self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
            self.assertTrue(w.io.cleanup()['stopped'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_peer_drift_after_partial_read_refuses_retry_and_keeps_pending(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d)
            vm.inventory['assignments']=vm.inventory['assignments'][:696]
            def changed(field,offset,page):
                if field=='assignments' and offset==500:
                    w.trial.capture.identity.return_value=dict(pid=56,start='124')
                return page
            vm.adjust=changed
            with mock.patch.object(h.time,'sleep') as sleep:
                with self.assertRaisesRegex(ValueError,'peer generation changed'):w.state('patched',before,150)
            sleep.assert_not_called();self.assertTrue(w.report['workload']['pending'])
            self.assertFalse(w.report['workload']['patchedWorkloadVerified']);self.assertTrue(w.io.cleanup()['stopped'])

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata and host-workload cleanup; mandatory in full POSIX gate')
    def test_original_short_cohort_timeout_preserves_primary_and_host_only_restoration(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);w.baseline=before
            w.report.update(error='primary activation failure',originalFileRestored=True,originalServerReady=True)
            vm.inventory['assignments']=vm.inventory['assignments'][:696]
            clock=[100.0];w.io.deadline=106
            def advance(delay):clock[0]+=delay
            with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),
                  mock.patch.object(h.time,'sleep',side_effect=advance),mock.patch.object(w,'flows') as flows):
                w.original()
            self.assertEqual(w.report['error'],'primary activation failure');self.assertTrue(w.report['originalServerReady'])
            self.assertFalse(w.report['workload']['originalWorkloadRestored']);self.assertTrue(w.report['workload']['pending'])
            self.assertIn('bounded full workload readiness',w.report['workload']['originalWorkloadError'])
            flows.assert_not_called();self.assertTrue(w.io.cleanup()['stopped'])

    def test_compact_state_actual_bytes_are_counted_and_cap_failure_keeps_evidence(self):
        for exhausted in (False, True):
            with self.subTest(exhausted=exhausted),tempfile.TemporaryDirectory() as d:
                w,_,before,_=self.functional(d)
                if exhausted:w.io.extra_bytes=h.WORKLOAD_ARTIFACT_LIMIT
                previous=w.io.extra_bytes
                if exhausted:
                    with self.assertRaisesRegex(ValueError,'full workload artifact byte bound exceeded'):
                        w.state('patched',before,150)
                else:w.state('patched',before,150)
                pin=w.report['workload']['patched']['state'];path=pathlib.Path(pin['path'])
                body=path.read_bytes();value=json.loads(body)
                self.assertEqual(value,before)
                self.assertEqual(body,(json.dumps(value,ensure_ascii=False,allow_nan=False,
                                                  separators=(',', ':'))+'\n').encode())
                self.assertEqual(pin['bytes'],len(body));self.assertEqual(pin['sha256'],sha(body))
                self.assertEqual(w.io.extra_bytes,previous+len(body))
                self.assertEqual(w.report['workload']['patched']['complete'],not exhausted)
                if exhausted:self.assertNotIn('kernelProof',w.report['workload']['patched'])
                self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
                self.assertIn('full fields',w.report['workload']['stateSerialization'])

    def test_offline_full_reference_and_ack_scope_rejects_missing_or_changed_identity(self):
        with tempfile.TemporaryDirectory() as d:
            w,_,reference,wire=self.functional(d)
            self.assertEqual(h.workload_inputs(reference,wire)['flows'],2000)
            for field in ('incomplete','boot','last-client','count','foreign-route'):
                with self.subTest(field=field):
                    before,ack=copy.deepcopy(reference),copy.deepcopy(wire)
                    if field=='incomplete':ack['complete']=False
                    if field=='boot':ack['guestBootId']='other'
                    if field=='last-client':ack['clients'][-1]['mac']=ack['clients'][0]['mac']
                    if field=='count':before['inventory']['sessions'].pop()
                    if field=='foreign-route':before['snapshot']['routes']='unread'
                    with self.assertRaises((ValueError,KeyError)):h.workload_inputs(before,ack)
            w.trial.guard.assert_not_called()

    def test_full_kernel_proof_allows_ppp_ip_recreation_but_forbids_remap_config_and_boot(self):
        from test_network_window import workload
        with tempfile.TemporaryDirectory() as d:
            w,_,before,_=self.functional(d);after=copy.deepcopy(before)
            kernel,after['inventory']=workload(1,wan=500,lan=1000)
            # PPP ifindices can change; physical VLAN identity remains fixed.
            for n in range(500):kernel['links']=kernel['links'].replace(str(14000+n)+': eth2.',str(10000+n)+': eth2.')
            for old,new in zip(before['inventory']['assignments'],after['inventory']['assignments']):
                kernel['rules']=kernel['rules'].replace(f'{new["pref"]}: from {new["ip"]} lookup ',f'{new["pref"]}: from {old["ip"]} lookup ')
                new.update(ip=old['ip'],mac=old['mac'])
            after['snapshot'].update(kernel)
            proof=w.proof(before,after);self.assertEqual(proof['movedClients'],[])
            for field in ('mapping','config','boot','last-rule'):
                with self.subTest(field=field):
                    changed=copy.deepcopy(after)
                    if field=='mapping':changed['inventory']['assignments'][0].update(wan='r5102',table=10102)
                    if field=='config':changed['snapshot']['config']='changed config'
                    if field=='boot':changed['snapshot']['boot']='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee\n'
                    if field=='last-rule':
                        row=changed['inventory']['assignments'][-1]
                        changed['snapshot']['rules']=changed['snapshot']['rules'].replace(
                            f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}','')
                    with self.assertRaises(ValueError):w.proof(before,changed)

    def test_failed_strict_state_keeps_raw_hash_and_does_not_retry_or_claim_ready(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d)
            a,b=vm.inventory['assignments'][:2]
            a_fields,b_fields=({k:r[k] for k in ('wan','table','wanIp')} for r in (a,b))
            a.update(b_fields);b.update(a_fields)
            with self.assertRaisesRegex(ValueError,'identities/WANs/tables changed'):w.state('patched',before,150)
            row=w.report['workload']['patched'];self.assertFalse(row['complete'])
            self.assertTrue(pathlib.Path(row['state']['path']).is_file());self.assertGreater(w.io.extra_bytes,0)
            self.assertFalse(w.report['workload']['patchedWorkloadVerified'])

    def test_incomplete_read_is_explicit_and_bounded_with_no_zero_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,before,_=self.functional(d);vm.info['wanbind']['instances'][0]['waiting']=1000
            w.io.deadline=time.monotonic()+h.ROLLBACK_RESERVE+.03
            with self.assertRaises(TimeoutError):w.state('patched',before,150)
            row=w.report['workload']['patched'];self.assertFalse(row['complete'])
            self.assertGreaterEqual(len(row['observations']),1);self.assertNotIn('kernelProof',row)

    def test_current_preparation_peer_generation_and_wire_drift_are_not_waited_away(self):
        for field in ('boot','peer','wire'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                w,vm,before,_=self.functional(d)
                if field=='boot':w.trial.descriptor['guestBootId']='other'
                if field=='peer':w.trial.capture.identity.return_value=dict(pid=56,start='124')
                if field=='wire':pathlib.Path(w.wire_pin['path']).write_bytes(b'{}')
                with self.assertRaises(ValueError):w.state('before',before,60)

    def test_original_workload_error_stays_separate_from_host_and_primary_failure(self):
        with tempfile.TemporaryDirectory() as d:
            w,_,_,_=self.functional(d);w.report.update(error='primary patched failure',originalFileRestored=True,originalServerReady=True)
            w.state=mock.Mock(side_effect=ValueError('strict mapping failed'));w.flows=mock.Mock()
            w.original()
            self.assertEqual(w.report['error'],'primary patched failure');self.assertTrue(w.report['originalServerReady'])
            self.assertFalse(w.report['workload']['originalWorkloadRestored']);self.assertTrue(w.report['workload']['pending'])
            self.assertIn('strict mapping failed',w.report['workload']['originalWorkloadError']);w.flows.assert_not_called()

    def test_workload_pinned_json_caps_before_decode_hash_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);pin=put(p/'input',b'{}')
            self.assertEqual(h.pinned_workload_json(p/'input',pin['sha256'])[0],{})
            with self.assertRaises(ValueError):h.pinned_workload_json(p/'input','0'*64)
            with mock.patch.object(h,'WORKLOAD_BYTES',1),self.assertRaises(ValueError):h.pinned_workload_json(p/'input',pin['sha256'])
            (p/'link').symlink_to(p/'input')
            with self.assertRaises(ValueError):h.pinned_workload_json(p/'link',pin['sha256'])


class FunctionalFlowTests(FunctionalFixtures,unittest.TestCase):
    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata; mandatory configured-policy full gate')
    def test_configured_flow_uses_frozen_current_map_and_never_refreshes_after_movement(self):
        import rig_runner
        from test_mapping_policy import swap_clients
        for failure in (None,'old-selected','after-move','after-pref','ready-file'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as d:
                w,vm,reference,_=FunctionalProofTests.configured(self,d)
                swap_clients(dict(snapshot=vm.kernel,inventory=vm.inventory))
                ready=w.state('patched',w.baseline,150);ready_pin=w.ready['patched'][1]
                original=copy.deepcopy(ready)
                selected=reference['inventory']['assignments'] if failure=='old-selected' else ready['inventory']['assignments']
                raw=dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',guestBootId=BOOT,clients=1000,
                    errors=[],selected=copy.deepcopy(selected),results=[dict(exit=0)]*1000,observed=[{}]*2000,
                    dhcpEvidence=dict(path=w.wire_pin['path'],sha256=w.wire_pin['sha256']))
                def run(plan,profile,out,options,executor,*,lock_descriptor):
                    self.assertEqual(lock_descriptor,9)
                    out.mkdir();body=json.dumps(raw).encode();put(out/'raw.json',body)
                    result=dict(complete=True,rawSha256=sha(body));put(out/'result.json',json.dumps(result).encode())
                    if failure=='after-move':swap_clients(dict(snapshot=vm.kernel,inventory=vm.inventory),2,3)
                    elif failure=='after-pref':
                        one,two=vm.inventory['assignments'][2:4];one['pref'],two['pref']=two['pref'],one['pref']
                    return result
                if failure=='ready-file':pathlib.Path(ready_pin['path']).write_bytes(b'{}')
                with mock.patch.object(rig_runner,'run_case',side_effect=run) as runner:
                    if failure is None:w.flows('patched')
                    else:
                        with self.assertRaises(ValueError):w.flows('patched')
                self.assertEqual(w.ready['patched'][0],original)
                self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
                if failure=='ready-file':runner.assert_not_called()
                else:runner.assert_called_once()
                if failure is None:
                    self.assertTrue(w.report['workload']['patchedForwarding']['mappingUnchanged'])
                    self.assertEqual(w.report['workload']['patchedForwarding']['readyState'],ready_pin)
                    self.assertEqual(w.report['workload']['patched-after-flows']['comparison'],'same-phase')
                    self.assertEqual(w.report['workload']['patched-after-flows']['kernelProof']['movedClients'],[])
                else:self.assertNotIn('mappingUnchanged',w.report['workload'].get('patchedForwarding',{}))

    def flow_case(self,d,change=None,used=0):
        import rig_runner
        w,_,reference,_=self.functional(d);w.baseline=reference;post=mock.Mock();w.state=post
        w.io.bytes=used
        directory=w.vm.out/'forwarding-patched'
        raw=dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',guestBootId=BOOT,clients=1000,
            errors=[],selected=copy.deepcopy(reference['inventory']['assignments']),results=[dict(exit=0)]*1000,
            observed=[{}]*2000,dhcpEvidence=dict(path=w.wire_pin['path'],sha256=w.wire_pin['sha256']))
        if change=='mapping':raw['selected'][-1]['wan']='r5101'
        if change=='counts':raw['observed'].pop()
        if change=='boot':raw['guestBootId']='other'
        if change=='ack':raw['dhcpEvidence']['sha256']='0'*64
        def run(plan,profile,out,options,executor,*,lock_descriptor):
            self.assertEqual(lock_descriptor,9);self.assertEqual(plan['requestedLoad'],dict(wanInterfaces=500,lanClientIps=1000))
            self.assertEqual(plan['timeoutSeconds'],120);self.assertEqual(options['wire_clients'],w.wire_pin['path'])
            out.mkdir();body=json.dumps(raw).encode();put(out/'raw.json',body)
            result=dict(complete=change!='failed',rawSha256=sha(body));put(out/'result.json',json.dumps(result).encode())
            return result
        with mock.patch.object(rig_runner,'run_case',side_effect=run) as runner:
            if change is None:w.flows('patched')
            else:
                with self.assertRaises(ValueError):w.flows('patched')
        return w,post,runner

    def test_existing_forwarding_case_uses_same_lease_and_checks_postflow_full_state(self):
        with tempfile.TemporaryDirectory() as d:
            w,post,runner=self.flow_case(d)
            self.assertTrue(w.report['workload']['patchedForwarding']['mappingUnchanged'])
            self.assertEqual(w.report['workload']['patchedForwarding']['flows'],2000)
            post.assert_called_once_with('patched-after-flows',w.baseline,60,reserve=h.ROLLBACK_RESERVE)
            runner.assert_called_once()

    def test_forwarding_admission_keeps_ten_mib_reserve_and_host_bytes(self):
        import rig_runner
        threshold=h.WORKLOAD_ARTIFACT_LIMIT-10*1024**2
        with tempfile.TemporaryDirectory() as d:
            w,post,runner=self.flow_case(d,used=threshold)
            self.assertTrue(w.report['workload']['patchedForwarding']['complete'])
            self.assertLessEqual(w.io.used(),h.WORKLOAD_ARTIFACT_LIMIT)
            runner.assert_called_once();post.assert_called_once()
        for host_bytes in (0,60228):
            with self.subTest(host_bytes=host_bytes),tempfile.TemporaryDirectory() as d:
                w,_,_,_=self.functional(d)
                w.io.bytes=threshold-host_bytes+1;w.io.host_reader.bytes=host_bytes
                with mock.patch.object(rig_runner,'run_case') as runner,\
                     self.assertRaisesRegex(ValueError,'forwarding artifact reserve exhausted before child'):
                    w.flows('original')
                runner.assert_not_called()
                self.assertFalse((w.vm.out/'forwarding-original').exists())
                self.assertFalse(w.report['workload']['originalWorkloadRestored'])

    def test_forwarding_wrong_mapping_boot_ack_counts_or_failure_never_pass(self):
        for field in ('mapping','boot','ack','counts','failed'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                w,post,_=self.flow_case(d,field)
                self.assertFalse(w.report['workload']['patchedWorkloadVerified']);post.assert_not_called()
                self.assertTrue(pathlib.Path(w.report['workload']['patchedForwarding']['result']['path']).is_file())

    def test_workload_readiness_and_forwarding_failures_always_restore_host(self):
        for phase in ('before','patched'):
            with self.subTest(phase=phase):
                trial=MemoryTrial();events=[]
                def before():
                    events.append('before')
                    if phase=='before':raise ValueError('baseline workload failure')
                def patched():events.append('patched');raise ValueError('patched forwarding failure')
                trial.run(before=before,patched=patched)
                self.assertTrue(trial.report['originalFileRestored']);self.assertTrue(trial.report['originalServerReady'])
                self.assertFalse(trial.report['complete']);self.assertIn('workload failure' if phase=='before' else 'forwarding failure',trial.report['error'])
                if phase=='before':self.assertNotIn('swap-candidate',trial.actions)

    def test_real_run_case_passes_same_lease_and_bounded_executor_writes_exact_logs(self):
        import rig_runner
        with tempfile.TemporaryDirectory() as d:
            w,_,reference,_=self.functional(d);w.baseline=reference;w.state=mock.Mock()
            put(pathlib.Path(w.profile['identity']),b'owned synthetic key');put(pathlib.Path(w.profile['knownHosts']),b'synthetic host')
            w.profile['profilePath']=put(pathlib.Path(d)/'profile.json',json.dumps(w.profile).encode())['path']
            raw=dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',guestBootId=BOOT,clients=1000,
                errors=[],selected=reference['inventory']['assignments'],results=[dict(exit=0)]*1000,observed=[{}]*2000,
                dhcpEvidence=dict(path=w.wire_pin['path'],sha256=w.wire_pin['sha256']))
            def execute(label,argv,**kwargs):
                self.assertEqual(label,'forwarding-patched');self.assertEqual(kwargs['mode'],'maintenance')
                put(kwargs['directory']/'raw.json',json.dumps(raw).encode())
                return h.SimpleNamespace(returncode=0,stdout=b'owned output',stderr=b'')
            with (mock.patch.object(w.io,'execute',side_effect=execute),mock.patch.object(rig_runner,'source_hashes',return_value={}),
                  mock.patch.object(rig_runner,'verify_target_lock') as lease,
                  mock.patch.object(rig_runner,'target_lock',side_effect=AssertionError('nested lock'))):
                w.flows('patched')
            lease.assert_called_once_with(w.profile,9)
            self.assertEqual((w.vm.out/'forwarding-patched/stdout.log').read_bytes(),b'owned output')
            self.assertTrue(w.report['workload']['patchedForwarding']['complete'])

    def test_forwarding_raw_overlimit_is_refused_before_existing_json_loader(self):
        import rig_runner
        with tempfile.TemporaryDirectory() as d:
            w,_,reference,_=self.functional(d);w.baseline=reference;w.state=mock.Mock()
            put(pathlib.Path(w.profile['identity']),b'key');put(pathlib.Path(w.profile['knownHosts']),b'host')
            w.profile['profilePath']=put(pathlib.Path(d)/'profile.json',json.dumps(w.profile).encode())['path']
            def execute(label,argv,**kwargs):
                put(kwargs['directory']/'raw.json',b'x'*(h.WORKLOAD_BYTES+1))
                return h.SimpleNamespace(returncode=0,stdout=b'',stderr=b'')
            with (mock.patch.object(w.io,'execute',side_effect=execute),mock.patch.object(rig_runner,'source_hashes',return_value={}),
                  mock.patch.object(rig_runner,'verify_target_lock'),mock.patch.object(rig_runner.json,'loads') as loader,
                  self.assertRaisesRegex(ValueError,'closed forwarding artifacts exceed bound')):
                w.flows('patched')
            loader.assert_not_called();self.assertFalse(w.report['workload']['patchedWorkloadVerified'])


class WorkloadIOTests(unittest.TestCase):
    def test_host_reads_share_global_byte_budget_without_hiding_rollback_reader(self):
        base=mock.Mock();w=mock.Mock();w.used.return_value=32*1024**2
        reader=h.SharedHostReads(base,w)
        with self.assertRaises(ValueError):reader.read('bounded',['owned'],256*1024)
        with self.assertRaises(ValueError):reader.proc_read('bounded','synthetic')
        base.read.assert_not_called();base.proc_read.assert_not_called()
        w.used.return_value=0
        reader.read('bounded',['owned'],256*1024);reader.proc_read('bounded','synthetic')
        base.read.assert_called_once_with('bounded',['owned'],256*1024);base.proc_read.assert_called_once_with('bounded','synthetic')

    def test_owned_real_child_output_and_timeout_caps_reap_without_host_inventory(self):
        for body,error in (("print('ok')",None),("import os;os.write(1,b'x'*(2*1024**2+1))",ValueError),
                ("import time;time.sleep(10)",TimeoutError)):
            with self.subTest(body=body),tempfile.TemporaryDirectory() as d:
                report={};w=h.WorkloadIO(d,report,mock.Mock(),mock.Mock(bytes=0))
                with mock.patch.object(h,'group_members',return_value=[]):
                    if error is None:self.assertEqual(w.execute('owned',[sys.executable,'-c',body],seconds=.5).stdout,b'ok\n')
                    else:
                        with self.assertRaises(error):w.execute('owned',[sys.executable,'-c',body],seconds=.1)
                self.assertIsNone(w.child);self.assertIsNone(report['activeWorkloadChild']);self.assertIsNone(report['workloadChildIntent'])
                self.assertTrue(w.records[0]['cleanup']['stopped']);self.assertLessEqual(w.bytes,2*1024**2+16384)

    def test_unknown_stdin_and_exhausted_artifact_reserve_never_start_a_child(self):
        with tempfile.TemporaryDirectory() as d:
            w=h.WorkloadIO(d,{},mock.Mock(),mock.Mock(bytes=0))
            with mock.patch.object(h.subprocess,'Popen') as spawned:
                with self.assertRaisesRegex(ValueError,'exact pinned'):w.execute('script',['fake'],data=b'runtime-code')
                w.extra_bytes=32*1024**2
                with self.assertRaisesRegex(ValueError,'reserve exhausted'):w.execute('cap',['fake'])
            spawned.assert_not_called()

    def test_cleanup_keeps_owned_handle_on_signal_error_for_bounded_retry(self):
        with tempfile.TemporaryDirectory() as d:
            report=dict(activeWorkloadChild=dict(pid=555,start=10),workloadChildIntent=dict(argv=['owned']))
            w=h.WorkloadIO(d,report,mock.Mock(),mock.Mock(bytes=0));child=mock.Mock(pid=555,returncode=None)
            child.wait.return_value=0;w.child=child;w.expected=dict(pid=555,start=10)
            with (mock.patch.object(h,'process_start',return_value=10),mock.patch.object(h.os,'getpgid',return_value=555),
                  mock.patch.object(h.os,'killpg',side_effect=[OSError('signal error'),None]) as signals,
                  mock.patch.object(h,'group_members',return_value=[])):
                first=w.cleanup();self.assertFalse(first['stopped']);self.assertIs(w.child,child)
                second=w.cleanup();self.assertTrue(second['stopped']);self.assertIsNone(w.child)
            self.assertEqual(signals.call_args_list,[mock.call(555,h.signal.SIGTERM)]*2)

    def test_owned_unreaped_child_escalation_is_bounded_and_group_identity_checked(self):
        with tempfile.TemporaryDirectory() as d:
            report=dict(activeWorkloadChild=dict(pid=555,start=10),workloadChildIntent=dict(argv=['owned']))
            w=h.WorkloadIO(d,report,mock.Mock(),mock.Mock(bytes=0));child=mock.Mock(pid=555,returncode=None)
            child.wait.side_effect=[subprocess.TimeoutExpired('owned',1),0];w.child=child;w.expected=dict(pid=555,start=10)
            with (mock.patch.object(h,'process_start',return_value=10),mock.patch.object(h.os,'getpgid',return_value=555),
                  mock.patch.object(h.os,'killpg') as sent,mock.patch.object(h,'group_members',return_value=[])):
                self.assertTrue(w.cleanup()['stopped'])
            self.assertEqual(sent.call_args_list,[mock.call(555,h.signal.SIGTERM),mock.call(555,h.signal.SIGKILL)])
            self.assertEqual(child.wait.call_args_list,[mock.call(timeout=1)]*2)

    def test_primary_timeout_survives_artifact_write_failure(self):
        with tempfile.TemporaryDirectory() as d:
            w=h.WorkloadIO(d,{},mock.Mock(),mock.Mock(bytes=0));opened=pathlib.Path.open
            def open_file(path,*args,**kwargs):
                if path.name.startswith('workload-'):raise OSError('artifact save failed')
                return opened(path,*args,**kwargs)
            with (mock.patch.object(h,'group_members',return_value=[]),mock.patch.object(pathlib.Path,'open',open_file),
                  self.assertRaises(TimeoutError)):
                w.execute('owned',[sys.executable,'-c','import time;time.sleep(10)'],seconds=.1)
            self.assertIn('TimeoutError',w.records[0]['error']);self.assertTrue(w.records[0]['artifactErrors'])

    def test_generation_mismatch_or_remaining_group_stays_pending_without_foreign_signal(self):
        with tempfile.TemporaryDirectory() as d:
            report=dict(activeWorkloadChild=dict(pid=555,start=10),workloadChildIntent=dict(argv=['owned']))
            w=h.WorkloadIO(d,report,mock.Mock(),mock.Mock(bytes=0));child=mock.Mock(pid=555,returncode=None)
            w.child=child;w.expected=dict(start=10)
            with mock.patch.object(h,'process_start',return_value=11),mock.patch.object(h.os,'killpg') as sent:
                self.assertFalse(w.cleanup()['stopped'])
            sent.assert_not_called();self.assertIs(w.child,child)
            child.returncode=0;child.wait.return_value=0
            with mock.patch.object(h,'group_members',return_value=[dict(pid=556,start=12)]):self.assertFalse(w.cleanup()['stopped'])
            self.assertFalse(w.cleanup()['stopped']);self.assertEqual(report['activeWorkloadChild']['pid'],555)

    def test_watchdog_unknown_spawn_or_changed_argv_never_signals(self):
        for child,intent in ((None,dict(argv=['owned'])),(dict(pid=555,start=10,argv=['owned']),dict(argv=['owned']))):
            report=dict(activeWorkloadChild=child,workloadChildIntent=intent)
            with (mock.patch.object(h,'controller_alive',return_value=True),mock.patch.object(h,'read_text',return_value='foreign\0'),
                  mock.patch.object(h.os,'pidfd_open') as opened,mock.patch.object(h.signal,'pidfd_send_signal') as sent,
                  self.assertRaises(ValueError)):
                h.stop_saved_workload_child(report,dict(workloadFlowArgv=[['owned']]))
            opened.assert_not_called();sent.assert_not_called();self.assertEqual(report['activeWorkloadChild'],child)

    def test_watchdog_exact_owned_leader_stops_but_unproved_descendant_stays_pending(self):
        for descendants in ([],[dict(pid=556,start=11)]):
            report=dict(activeWorkloadChild=dict(pid=555,start=10,argv=['owned']),workloadChildIntent=dict(argv=['owned']))
            with (mock.patch.object(h,'controller_alive',return_value=True),mock.patch.object(h,'read_text',return_value='owned\0'),
                  mock.patch.object(h.os,'getpgid',return_value=555),mock.patch.object(h.os,'pidfd_open',return_value=18),
                  mock.patch.object(h.signal,'pidfd_send_signal') as sent,mock.patch.object(h.os,'close'),
                  mock.patch.object(h.select,'select',return_value=([18],[],[])),mock.patch.object(h,'group_members',return_value=descendants)):
                if descendants:
                    with self.assertRaisesRegex(ValueError,'group remains'):h.stop_saved_workload_child(report,dict(workloadFlowArgv=[['owned']]))
                else:h.stop_saved_workload_child(report,dict(workloadFlowArgv=[['owned']]))
            sent.assert_called_once_with(18,h.signal.SIGTERM)
            self.assertEqual(report['activeWorkloadChild'] is None,not descendants)


class ControllerTests(unittest.TestCase):
    def test_configured_mapping_flag_refuses_unverified_scope_before_any_input_or_target(self):
        for phase in ('plan','trial','activate','rollback','watchdog'):
            with self.subTest(phase=phase),mock.patch.object(cli,'read_file',side_effect=AssertionError('input read')):
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as raised:
                    cli.main(['--phase',phase,'--profile','absent','--mapping-policy','configured'])
                self.assertEqual(raised.exception.code,2)

    @unittest.skipUnless(os.name=='posix','POSIX exact fd/path metadata; mandatory configured-policy full gate')
    def test_configured_plan_is_requested_only_and_never_mints_policy_or_calls_live_tools(self):
        with tempfile.TemporaryDirectory() as d:
            p,argv=self.files(d)
            for name,flag,digest in (('before','before','before-sha256'),('wire','wire-clients','wire-sha256')):
                pin=put(p/name,b'{}');argv+=['--'+flag,pin['path'],'--'+digest,pin['sha256']]
            with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'workload_inputs',return_value={}),
                  mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'target_lock',side_effect=AssertionError('live')),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv+['--verify-workload','--mapping-policy','configured']),0)
            report=json.loads((p/'evidence/result.json').read_text())
            self.assertEqual(report['requestedMappingPolicy'],'configured')
            self.assertNotIn('mappingPolicy',report);self.assertNotIn('mappingPolicyWitness',report)
            self.assertFalse(report['workloadVerified']);self.assertFalse(report['acceptance'])

    def test_cold_mode_rejects_unverified_or_unbounded_modes_offline(self):
        for extra in (['--cold-cycles','1'],['--cold-cycles','4','--verify-workload']):
            with tempfile.TemporaryDirectory() as d:
                _,argv=self.files(d)
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as raised:cli.main(argv+extra)
                self.assertEqual(raised.exception.code,2)

    def test_opt_in_cold_plan_names_bounds_without_live_calls(self):
        with tempfile.TemporaryDirectory() as d:
            p,argv=self.files(d)
            for name,flag,digest_flag in (('before','before','before-sha256'),('wire','wire-clients','wire-sha256')):
                pin=put(p/name,b'{}');argv+=['--'+flag,pin['path'],'--'+digest_flag,pin['sha256']]
            with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'workload_inputs',return_value={}),
                  mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'target_lock',side_effect=AssertionError('live')),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv+['--verify-workload','--cold-cycles','3']),0)
            report=json.loads((p/'evidence/result.json').read_text())
            self.assertEqual(report['limits']['maxTrialSeconds'],2400);self.assertEqual(report['limits']['watchdogSeconds'],2700)
            self.assertEqual(report['limits']['recoveryReserveSeconds'],600);self.assertFalse(report['coldAccepted'])
    def files(self,d,phase='plan'):
        _,profile,proof=fixture(d);p=pathlib.Path(d)
        put(p/'profile',json.dumps(profile).encode());put(p/'proof',json.dumps(proof).encode())
        argv=['--phase',phase,'--profile',str(p/'profile'),'--build-proof',str(p/'proof'),'--build-sha256',sha((p/'proof').read_bytes()),'--out',str(p/'evidence')]
        return p,argv

    def test_offline_plan_and_source_drift(self):
        for drift in (False,True):
            with self.subTest(drift=drift),tempfile.TemporaryDirectory() as d:
                p,argv=self.files(d)
                with (mock.patch.object(cli,'validate_build',return_value=dict(qualification='host only')),
                      mock.patch.object(cli,'source_pins',side_effect=[{}, {'changed':'hash'}] if drift else [{},{}]),
                      mock.patch.object(cli,'target_lock',side_effect=AssertionError('live lock')),
                      contextlib.redirect_stdout(io.StringIO())):
                    code=cli.main(argv)
                report=json.loads((p/'evidence/result.json').read_text());self.assertEqual(code,1 if drift else 0)
                self.assertFalse(report['acceptance']);self.assertFalse(report['workloadVerified'])

    def prepared(self,d):
        p,argv=self.files(d,'prepare')
        for name,flag,digest_flag in (('manual','manual-recovery','manual-sha256'),('forward','baseline-forwarding','forwarding-sha256'),('cold','cold-proof','cold-sha256')):
            pin=put(p/name,b'{}');argv+=['--'+flag,pin['path'],'--'+digest_flag,pin['sha256']]
        return p,argv

    def test_prepare_original_error_and_cleanup_retry_before_unlock(self):
        with tempfile.TemporaryDirectory() as d:
            p,argv=self.prepared(d);events=[]
            @contextlib.contextmanager
            def lock(_):
                events.append('lock')
                try:yield 9
                finally:events.append('unlock')
            reader=mock.Mock(records=[],bytes=0)
            reader.close.side_effect=lambda:events.append('cleanup') or dict(stopped=True)
            with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'recovery_inputs',return_value={}),
                  mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'target_lock',side_effect=lock),
                  mock.patch.object(cli,'verify_target_lock'),mock.patch.object(cli,'ReadCommands',return_value=reader),
                  mock.patch.object(cli,'BoundedConsole'),mock.patch.object(cli,'prepare_report',side_effect=ValueError('original console mismatch')),
                  contextlib.redirect_stdout(io.StringIO())):self.assertEqual(cli.main(argv),1)
            report=json.loads((p/'evidence/result.json').read_text())
            self.assertIn('original console mismatch',report['error']);self.assertFalse(report['complete'])
            self.assertLess(events.index('cleanup'),events.index('unlock'));self.assertTrue(report['childCleanup']['stopped'])

    def test_lock_exit_interruption_cannot_false_green(self):
        with tempfile.TemporaryDirectory() as d:
            p,argv=self.prepared(d)
            @contextlib.contextmanager
            def lock(_):
                yield 9
                raise KeyboardInterrupt('lock exit interruption')
            reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
            with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'recovery_inputs',return_value={}),
                  mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'target_lock',side_effect=lock),
                  mock.patch.object(cli,'verify_target_lock'),mock.patch.object(cli,'ReadCommands',return_value=reader),
                  mock.patch.object(cli,'BoundedConsole'),mock.patch.object(cli,'prepare_report',return_value=dict(complete=True)),
                  contextlib.redirect_stdout(io.StringIO())):self.assertEqual(cli.main(argv),1)
            report=json.loads((p/'evidence/result.json').read_text());self.assertFalse(report['complete'])
            self.assertIn('lock exit interruption',report['error'])

    def test_trial_arms_before_run_and_disarms_only_after_restored_cleanup(self):
        self.trial_case(False)

    def test_failed_watchdog_start_restores_original_without_trial_mutations(self):
        self.trial_case(True)

    def test_functional_trial_gates_complete_on_both_workloads_and_keeps_default_acceptance_false(self):
        self.trial_case(False,functional_mode=True)
        self.trial_case(False,functional_mode=True,original_failure=True)

    def test_functional_child_pending_keeps_watchdog_armed_before_unlock(self):
        self.trial_case(False,functional_mode=True,pending_child=True)

    def test_invalid_borrowed_lease_refused_before_evidence_or_live_calls(self):
        import rig_runner
        with tempfile.TemporaryDirectory() as d:
            p,argv=self.files(d,'trial');profile=cli.load_profile(p/'profile')
            wrong=p/'wrong-lock';wrong.write_bytes(b'{}')
            with wrong.open('rb') as stream,rig_runner.target_lock(profile) as lease:
                closed=os.dup(lease);os.close(closed)
                for descriptor in (1,stream.fileno(),closed):
                    with self.subTest(descriptor=descriptor),mock.patch.object(cli,'validate_build') as build,\
                            mock.patch.object(cli,'target_lock',side_effect=AssertionError('nested lock')),\
                            mock.patch.object(cli,'stage_trial') as stage,mock.patch.object(cli,'BoundedConsole') as vm:
                        with self.assertRaises((ValueError,OSError)):cli.main(argv,lock_descriptor=descriptor)
                        build.assert_not_called();stage.assert_not_called();vm.assert_not_called()
                        self.assertFalse((p/'evidence').exists())
                rig_runner.verify_target_lock(profile,lease)

    def test_independent_watchdog_cannot_borrow_controller_lease(self):
        with tempfile.TemporaryDirectory() as d:
            p,argv=self.files(d,'watchdog')
            with (mock.patch.object(cli,'watchdog') as recovery,mock.patch.object(cli,'verify_target_lock') as verify,
                  contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error):
                cli.main(argv,lock_descriptor=9)
            self.assertEqual(error.exception.code,2);recovery.assert_not_called();verify.assert_not_called()
            self.assertFalse((p/'evidence').exists())

    def test_borrowed_actual_lease_survives_trial_restore_and_exception_cleanup(self):
        import fcntl
        import rig_runner
        for arm_failure in (False,True):
            with self.subTest(arm_failure=arm_failure),tempfile.TemporaryDirectory() as d:
                p,argv=self.files(d,'trial');profile=cli.load_profile(p/'profile')
                build_pin=h.read_file(p/'proof')[1]
                prior=dict(case='host-peer-controller',phase='prepare',state='closed',complete=True,
                    sourceUnchanged=True,inputsUnchanged=True,toolHashes={},inputs=dict(build=build_pin),preparation={})
                pin=put(p/'preparation',json.dumps(prior).encode())
                argv+=['--prepare-proof',pin['path'],'--prepare-sha256',pin['sha256']]
                events=[];holder={};reader=mock.Mock(records=[],bytes=0);trial=mock.Mock();guard=mock.Mock()
                with rig_runner.target_lock(profile) as lease:
                    def locked():
                        rig_runner.verify_target_lock(profile,lease)
                        with (pathlib.Path(profile['rigRoot'])/'work/bm-test.lock').open('r+') as rival:
                            with self.assertRaises(BlockingIOError):fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    def stage(profile,prepared,build,pin,report,save,vm,journal):
                        locked();holder['report']=report;report['descriptor']={};events.append('stage')
                        return dict(private=str(p/'private'))
                    def arm(report):
                        locked();events.append('arm')
                        if arm_failure:raise ValueError('original watchdog arm error')
                    def restore():
                        locked();events.append('restore')
                        holder['report'].update(originalFileRestored=True,originalServerReady=True,recoveryPending=False)
                    def run():
                        locked();events.append('run');restore();holder['report']['complete']=True
                    def cleanup():locked();events.append('cleanup');return dict(stopped=True)
                    def disarm():locked();events.append('disarm');return dict(stopped=True,exit=0)
                    trial.run.side_effect=run;trial.restore.side_effect=restore;reader.close.side_effect=cleanup
                    guard.arm.side_effect=arm;guard.disarm.side_effect=disarm
                    guard.pending.return_value=dict(stopped=False,disarmed=False,recoveryPending=True)
                    with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'source_pins',return_value={}),
                          mock.patch.object(cli,'target_lock',side_effect=AssertionError('nested lock')) as own,
                          mock.patch.object(cli,'verify_target_lock',wraps=rig_runner.verify_target_lock) as verify,
                          mock.patch.object(cli,'ReadCommands',return_value=reader) as reader_factory,mock.patch.object(cli,'BoundedConsole'),
                          mock.patch.object(cli,'stage_trial',side_effect=stage),mock.patch.object(cli,'Trial',return_value=trial) as trial_factory,
                          mock.patch.object(cli,'WatchdogChild',return_value=guard),contextlib.redirect_stdout(io.StringIO())):
                        self.assertEqual(cli.main(argv,lock_descriptor=lease),1 if arm_failure else 0)
                    own.assert_not_called();self.assertEqual(verify.call_count,2);locked();os.fstat(lease)
                    if arm_failure:
                        self.assertNotIn('restore',events);self.assertNotIn('disarm',events)
                        trial.run.assert_not_called();trial.restore.assert_not_called()
                    else:
                        self.assertLess(events.index('restore'),events.index('cleanup'))
                        self.assertLess(events.index('cleanup'),events.index('disarm'))
                    report=json.loads((p/'evidence/result.json').read_text())
                    self.assertEqual(report['complete'],not arm_failure)
                    if arm_failure:self.assertTrue(report['recoveryPending'])
                    else:self.assertTrue(report['originalServerReady'])
                    self.assertFalse(report['acceptance']);self.assertFalse(report['coldAccepted'])
                    if arm_failure:
                        trial_factory.assert_not_called();reader_factory.assert_not_called()
                        trial.run.assert_not_called();trial.restore.assert_not_called()
                        guard.pending.assert_called_once();guard.disarm.assert_not_called()
                        self.assertIn('original watchdog arm error',report['error'])
                with (pathlib.Path(profile['rigRoot'])/'work/bm-test.lock').open('r+') as rival:
                    fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(rival,fcntl.LOCK_UN)

    def trial_case(self,arm_failure,functional_mode=False,original_failure=False,pending_child=False):
        with tempfile.TemporaryDirectory() as d:
            p,argv=self.files(d,'trial');build_pin=h.read_file(p/'proof')[1]
            prior=dict(case='host-peer-controller',phase='prepare',state='closed',complete=True,
                sourceUnchanged=True,inputsUnchanged=True,toolHashes={},inputs=dict(build=build_pin),preparation={})
            pin=put(p/'preparation',json.dumps(prior).encode())
            argv+=['--prepare-proof',pin['path'],'--prepare-sha256',pin['sha256']]
            if functional_mode:
                argv+=['--verify-workload']
                for name,flag,digest in (('before','before','before-sha256'),('wire','wire-clients','wire-sha256')):
                    item=put(p/name,b'{}');argv+=['--'+flag,item['path'],'--'+digest,item['sha256']]
            events=[];report_holder={}
            @contextlib.contextmanager
            def lock(_):
                events.append('lock')
                try:yield 9
                finally:events.append('unlock')
            reader=mock.Mock(records=[],bytes=0)
            reader.close.side_effect=lambda:events.append('reader-close') or dict(stopped=True)
            trial=mock.Mock();guard=mock.Mock()
            def stage(profile,prepared,build,pin,report,save,vm,journal):
                report_holder['report']=report;report['descriptor']={};events.append('stage')
                return dict(private=str(p/'private'))
            def arm(report):
                events.append('arm')
                if arm_failure:raise ValueError('original watchdog arm error')
            def restored():
                report_holder['report'].update(originalFileRestored=True,originalServerReady=True,recoveryPending=False)
                events.append('restore')
            def run(*,before=None,patched=None):
                events.append('trial-run')
                if before:before()
                if patched:patched()
                restored();report_holder['report']['complete']=True
            functional=mock.Mock();functional.io=mock.Mock(records=[],bytes=0,extra_bytes=0,deadline=900)
            functional.io.cleanup.return_value=dict(stopped=not pending_child)
            def functional_factory(profile,vm,report,save,host_reader,lease,reference,wire):
                self.assertEqual(lease,9)
                report['workload']=dict(patchedWorkloadVerified=False,originalWorkloadRestored=False,pending=True)
                def before():events.append('full-before')
                def patched():events.append('full-patched');report['workload']['patchedWorkloadVerified']=True
                def original():
                    events.append('full-original')
                    report['workload'].update(originalWorkloadRestored=not original_failure,pending=original_failure)
                functional.before.side_effect=before;functional.patched.side_effect=patched;functional.original.side_effect=original
                return functional
            trial.run.side_effect=run;trial.restore.side_effect=restored;guard.arm.side_effect=arm
            guard.disarm.side_effect=lambda:events.append('disarm') or dict(stopped=True,exit=0)
            guard.pending.return_value=dict(stopped=False,disarmed=False,recoveryPending=True)
            with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'source_pins',return_value={}),
                  mock.patch.object(cli,'target_lock',side_effect=lock),mock.patch.object(cli,'verify_target_lock'),
                  mock.patch.object(cli,'ReadCommands',return_value=reader),mock.patch.object(cli,'BoundedConsole'),
                  mock.patch.object(cli,'stage_trial',side_effect=stage),mock.patch.object(cli,'Trial',return_value=trial),
                  mock.patch.object(cli,'workload_inputs',return_value={}),
                  mock.patch.object(cli,'FunctionalWorkload',side_effect=functional_factory),
                  mock.patch.object(cli,'WatchdogChild',return_value=guard),contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv),1 if arm_failure or original_failure or pending_child else 0)
            report=json.loads((p/'evidence/result.json').read_text())
            self.assertEqual(events.count('lock'),1);self.assertEqual(events.count('unlock'),1)
            if pending_child:guard.disarm.assert_not_called();guard.pending.assert_called_once()
            elif not arm_failure:self.assertLess(events.index('restore'),events.index('disarm'))
            if not arm_failure:self.assertLess(events.index('reader-close'),events.index('unlock'))
            if arm_failure:
                trial.run.assert_not_called();trial.restore.assert_not_called();guard.disarm.assert_not_called()
                self.assertIn('original watchdog arm error',report['error']);self.assertFalse(report['complete'])
                self.assertTrue(report['recoveryPending'])
            else:self.assertLess(events.index('arm'),events.index('trial-run'))
            self.assertFalse(report['acceptance']);self.assertFalse(report['coldAccepted'])
            self.assertEqual(report['workloadVerified'],functional_mode and not original_failure)
            if functional_mode:
                self.assertFalse(report['hostTrialOnly']);self.assertLess(events.index('full-before'),events.index('full-patched'))
                self.assertLess(events.index('restore'),events.index('full-original'));self.assertLess(events.index('full-original'),events.index('reader-close'))


@unittest.skipUnless(sys.platform=='linux', 'actual POSIX file-pin and controller fences')
class InputPinSchemaTests(unittest.TestCase):
    def test_actual_basic_full_empty_and_configured_state_producer_keep_exact_schema(self):
        import peer_profile
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'state.json';path.write_bytes(b'{"observed":true}')
            basic=h.read_file(path)[1];full=h.file_record(path)
            state,retained=peer_profile._configured_state(full)
            self.assertEqual(state,dict(observed=True));self.assertEqual(retained,full)
            for pin in (basic,full,retained):
                before=copy.deepcopy(pin);self.assertTrue(h.verify_input_pin(pin));self.assertEqual(pin,before)
            path.write_bytes(b'')
            for pin in (h.read_file(path)[1],h.file_record(path)):
                self.assertEqual(pin['bytes'],0);self.assertTrue(h.verify_input_pin(pin))

    def test_unknown_partial_boolean_float_and_incoherent_pins_refuse_before_read(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'input';path.write_bytes(b'x');full=h.file_record(path)
            bad=[]
            row=copy.deepcopy(full);row['extra']='unknown';bad.append(row)
            row=copy.deepcopy(full);row.pop('gid');bad.append(row)
            for field in ('bytes','device','inode','mode','uid','gid'):
                for value in (True,float(full[field])):
                    row=copy.deepcopy(full);row[field]=value;bad.append(row)
            for field in ('device','inode','size','uid'):
                row=copy.deepcopy(full);row['identity'][field]=True;bad.append(row)
            for field in ('device','inode','uid'):
                row=copy.deepcopy(full);row[field]+=1;bad.append(row)
            row=copy.deepcopy(full);row['identity']['size']+=1;bad.append(row)
            row=copy.deepcopy(full);row['identity']['extra']=0;bad.append(row)
            row=copy.deepcopy(full);row['mode']=0o10000;bad.append(row)
            row=copy.deepcopy(full);row['sha256']='G'*64;bad.append(row)
            for pin in bad:
                with self.subTest(pin=pin),mock.patch.object(h,'file_record') as read:
                    with self.assertRaises(ValueError):h.verify_input_pin(pin)
                    read.assert_not_called()

    def test_content_and_same_bytes_replacement_inode_are_not_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'input';path.write_bytes(b'abc')
            basic=h.read_file(path)[1];full=h.file_record(path)
            path.write_bytes(b'xyz')
            for pin in (basic,full):self.assertFalse(h.verify_input_pin(pin))
            path.write_bytes(b'abc');replacement=pathlib.Path(d)/'replacement';replacement.write_bytes(b'abc')
            os.replace(replacement,path)
            self.assertNotEqual(path.stat().st_ino,full['inode'])
            for pin in (basic,full):self.assertFalse(h.verify_input_pin(pin))

    def test_full_mode_uid_gid_and_coherent_foreign_identity_drift_are_not_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'input';path.write_bytes(b'abc');os.chmod(path,0o600)
            pin=h.file_record(path);os.chmod(path,0o640)
            self.assertFalse(h.verify_input_pin(pin));os.chmod(path,0o600)
            for field in ('uid','gid','device','inode'):
                changed=copy.deepcopy(pin);changed[field]+=1
                if field in changed['identity']:changed['identity'][field]+=1
                with self.subTest(field=field):self.assertFalse(h.verify_input_pin(changed))

    def test_replacement_between_body_read_and_metadata_stat_is_incoherent(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'input';path.write_bytes(b'abc');pin=h.file_record(path)
            read=h.read_file;changed=False
            def replacing_read(name,maximum):
                nonlocal changed
                body,record=read(name,maximum)
                if not changed:
                    changed=True;replacement=pathlib.Path(d)/'replacement';replacement.write_bytes(body)
                    os.replace(replacement,path)
                return body,record
            with mock.patch.object(h,'read_file',side_effect=replacing_read):
                with self.assertRaisesRegex(ValueError,'input file metadata unread'):h.verify_input_pin(pin)
            self.assertTrue(changed)

    def test_content_and_permission_changes_between_closing_reads_are_rejected(self):
        for kind in ('body','mode'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as d:
                path=pathlib.Path(d)/'input';path.write_bytes(b'abc');os.chmod(path,0o600)
                pin=h.read_file(path)[1];record=h.file_record;calls=0
                def changing_record(name,maximum):
                    nonlocal calls
                    value=record(name,maximum);calls+=1
                    if calls==1:
                        if kind=='body':path.write_bytes(b'xyz')
                        else:os.chmod(path,0o640)
                    return value
                with mock.patch.object(h,'file_record',side_effect=changing_record):
                    self.assertFalse(h.verify_input_pin(pin))
                self.assertEqual(calls,2)

    def test_symlink_and_existing_byte_bound_cannot_become_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'input';path.write_bytes(b'abc');pin=h.file_record(path)
            with self.assertRaises(ValueError):h.verify_input_pin(pin,maximum=2)
            for maximum in (True,0,32*1024**2+1):
                with self.subTest(maximum=maximum),mock.patch.object(h,'file_record') as read:
                    with self.assertRaises(ValueError):h.verify_input_pin(pin,maximum=maximum)
                    read.assert_not_called()
            target=pathlib.Path(d)/'target';path.rename(target);path.symlink_to(target)
            with self.assertRaises(ValueError):h.verify_input_pin(pin)

    def test_actual_prepare_main_retains_rich_producer_pin_and_passes_closing_fence(self):
        import peer_profile
        with tempfile.TemporaryDirectory() as d:
            p,argv=ControllerTests().prepared(d)
            path=p/'current-state.json';path.write_bytes(b'{"observed":true}')
            _,full=peer_profile._configured_state(h.file_record(path))
            rollback=p/'rollback.json';rollback.write_bytes(b'{}');rollback_pin=h.read_file(rollback)[1]
            argv+=['--current-owned-rollback',str(rollback),'--current-owned-rollback-sha256',rollback_pin['sha256']]
            reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
            @contextlib.contextmanager
            def lock(_):yield 9
            with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'recovery_inputs',return_value={}),
                  mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'target_lock',side_effect=lock),
                  mock.patch.object(cli,'verify_target_lock'),mock.patch.object(cli,'ReadCommands',return_value=reader),
                  mock.patch.object(cli,'BoundedConsole'),mock.patch.object(cli,'prepare_report',return_value=dict(complete=True)),
                  mock.patch.object(peer_profile,'restored_rollback_witness',return_value=dict(rollback=rollback_pin,rawPins=[full])),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv),0)
            report=json.loads((p/'evidence/result.json').read_bytes())
            self.assertTrue(report['complete']);self.assertTrue(report['inputsUnchanged'])
            self.assertEqual(report['inputs']['currentOwnedRollbackRaw0'],full)
            self.assertFalse(report['acceptance']);self.assertFalse(report['recoveryPending'])
            reader.close.assert_called()

    def test_actual_prepare_main_refuses_rich_metadata_tamper_without_dropping_pin(self):
        import peer_profile
        with tempfile.TemporaryDirectory() as d:
            p,argv=ControllerTests().prepared(d);path=p/'current-state.json';path.write_bytes(b'{"observed":true}')
            _,full=peer_profile._configured_state(h.file_record(path));full['gid']+=1
            rollback=p/'rollback.json';rollback.write_bytes(b'{}');rollback_pin=h.read_file(rollback)[1]
            argv+=['--current-owned-rollback',str(rollback),'--current-owned-rollback-sha256',rollback_pin['sha256']]
            reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
            @contextlib.contextmanager
            def lock(_):yield 9
            with (mock.patch.object(cli,'validate_build',return_value={}),mock.patch.object(cli,'recovery_inputs',return_value={}),
                  mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'target_lock',side_effect=lock),
                  mock.patch.object(cli,'verify_target_lock'),mock.patch.object(cli,'ReadCommands',return_value=reader),
                  mock.patch.object(cli,'BoundedConsole'),mock.patch.object(cli,'prepare_report',return_value=dict(complete=True)),
                  mock.patch.object(peer_profile,'restored_rollback_witness',return_value=dict(rollback=rollback_pin,rawPins=[full])),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv),1)
            report=json.loads((p/'evidence/result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertFalse(report['inputsUnchanged'])
            self.assertEqual(report['inputs']['currentOwnedRollbackRaw0'],full)
            self.assertFalse(report['acceptance']);reader.close.assert_called()

    def test_actual_activate_main_rich_input_survives_preunlock_and_final_fences(self):
        # Reuse the existing actual-main activation fixture, adding a real rich
        # producer pin only to its synthetic retained inputs. Hardware remains fake.
        import peer_profile
        import test_peer_profile
        save=test_peer_profile.cli.save_report;retained=[]
        def saving(path,report):
            if report.get('phase')=='activate' and report.get('inputs',{}).get('before'):
                if 'inputPinFullFixture' not in report['inputs']:
                    _,pin=peer_profile._configured_state(h.file_record(report['inputs']['before']['path']))
                    report['inputs']['inputPinFullFixture']=pin;retained.append(copy.deepcopy(pin))
            save(path,report)
        with mock.patch.object(test_peer_profile.cli,'save_report',side_effect=saving):
            test_peer_profile.ActivationTests().test_controller_disarm_failure_rolls_back_and_lock_or_publication_failure_has_explicit_recovery()
        self.assertEqual(len(retained),4)
        for pin in retained:self.assertEqual(set(pin),{'path','bytes','sha256','identity','device','inode','mode','uid','gid'})



class ConfiguredColdPreparationTests(FunctionalFixtures,unittest.TestCase):
    """Real CLI and versioned raw consumers; only hardware/lease boundaries are mocked."""
    versioned_cold=ColdWorkloadTests.versioned_cold

    def preparation_fixture(self,d,*,configured=True,completed=True,cycles=1):
        args=RecoveryTests().inputs(d)
        cold,cold_pin,context=self.versioned_cold(d,configured=configured,completed=completed,cycles=cycles)
        profile=args[6];profile_pin=put(pathlib.Path(d)/'profile.json',json.dumps(profile).encode())
        args[0]['profileSha256']=profile_pin['sha256'];args[2]['profileSha256']=profile_pin['sha256']
        cold.update(target='bm-scale-s500',ssh='127.0.0.1:2222',profileSha256=profile_pin['sha256'],finishedAt='closed')
        if completed:
            cold['cycles'][-1]['backup']=args[4]['cycles'][0]['backup']
        else:
            cold['cycles']=copy.deepcopy(args[4]['cycles'])
        if configured:cold['mappingPolicyMode']='configured'
        args=list(args);args[4]=cold;args[5]=cold_pin;args[7]=profile_pin
        return args,context

    def invoke_prepare(self,d,args,*,mapping_mode='configured'):
        p=pathlib.Path(d);manual,manual_pin,forwarding,_,cold,_,profile,profile_pin=args
        _,build_profile,build=fixture(d)
        self.assertEqual(build_profile,profile)
        records={'forwarding':put(p/'forwarding.json',json.dumps(forwarding).encode())}
        manual['forwarding']['sha256']=records['forwarding']['sha256']
        records['manual']=put(pathlib.Path(manual_pin['path']),json.dumps(manual).encode())
        records['build']=put(p/'build.json',json.dumps(build).encode())
        records['cold']=put(pathlib.Path(args[5]['path']),json.dumps(cold).encode())
        body=b'[core]\nthread-count=4\n[ppp]\nlcp-echo-interval=30\nlcp-echo-failure=3\n'
        config=put(p/'original-peer.conf',body)
        argv=['--phase','prepare','--profile',profile_pin['path'],'--build-proof',records['build']['path'],
            '--build-sha256',records['build']['sha256'],'--manual-recovery',records['manual']['path'],
            '--manual-sha256',records['manual']['sha256'],'--baseline-forwarding',records['forwarding']['path'],
            '--forwarding-sha256',records['forwarding']['sha256'],'--cold-proof',records['cold']['path'],
            '--cold-sha256',records['cold']['sha256'],'--unit-cache-500','--unit-cache-config',config['path'],
            '--unit-cache-config-sha256',config['sha256'],'--mapping-policy',mapping_mode,'--out',str(p/'evidence')]
        seen=[]
        def hardware_prepare(profile,profile_pin,build,build_pin,recovery,vm,reader,**kwargs):
            seen.append(copy.deepcopy(recovery))
            result=dict(complete=True,acceptance=False,guestBootId=recovery['guestBootId'])
            if kwargs.get('mapping_policy')=='configured':
                context=cold.get('mappingPolicy')
                witness=cold.get('mappingPolicyWitness')
                if context is None:
                    workload,_,_,_=FunctionalProofTests.configured(self,d)
                    context=workload.mapping_policy;witness=workload.baseline['mappingPolicyWitness']
                result.update(mappingPolicy=context,mappingPolicyWitness=witness)
            return result
        @contextlib.contextmanager
        def lease(_):yield 9
        reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
        with (mock.patch.object(h.peer_build,'validate_proof'),
              mock.patch.object(h.peer_build,'patch_source',return_value=b'1lu << bit'),
              mock.patch.object(cli,'target_lock',side_effect=lease) as target,
              mock.patch.object(cli,'verify_target_lock'),mock.patch.object(cli,'ReadCommands',return_value=reader),
              mock.patch.object(cli,'BoundedConsole'),mock.patch.object(cli,'prepare_report',side_effect=hardware_prepare),
              mock.patch.object(cli,'Trial',side_effect=AssertionError('prepare constructed Trial')),
              mock.patch.object(cli,'WatchdogChild',side_effect=AssertionError('prepare started watchdog')),
              contextlib.redirect_stdout(io.StringIO())):
            self.last_prepare_target=target
            code=cli.main(argv)
        return code,json.loads((p/'evidence/result.json').read_text()),seen,target

    @unittest.skipUnless(os.name=='posix','POSIX real CLI/file metadata; mandatory configured cold preparation')
    def test_real_cli_configured_completed_cold_rebuilds_all_three_versioned_traffic_phases(self):
        with tempfile.TemporaryDirectory() as d:
            args,context=self.preparation_fixture(d,cycles=3)
            before=copy.deepcopy(args[4]);code,report,seen,_=self.invoke_prepare(d,args)
            self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertEqual(len(seen),1)
            witness=seen[0]['currentColdWitness'];self.assertEqual(witness['mappingPolicy'],context)
            self.assertEqual(witness['guestBootId'],'00000003-bbbb-cccc-dddd-eeeeeeeeeeee')
            self.assertTrue(witness['afterFlowsVerified']);self.assertEqual(witness['trafficClosureVersion'],1)
            self.assertEqual(witness['trafficProof']['movedClients'],[]);self.assertEqual(witness['stickyProof']['activeChoices'],1000)
            self.assertFalse(report['acceptance']);self.assertFalse(report['workloadVerified']);self.assertFalse(report['coldAccepted'])
            self.assertNotIn('currentRollbackWitness',seen[0]);self.assertNotIn('currentOwnedRollback',report['inputs'])
            self.assertEqual(args[4],before)

    @unittest.skipUnless(os.name=='posix','POSIX real CLI/file metadata; mandatory restored-only cold preparation')
    def test_real_cli_configured_failed_restored_cold_stays_failed_without_qualification_grant(self):
        with tempfile.TemporaryDirectory() as d:
            args,context=self.preparation_fixture(d,completed=False)
            original=copy.deepcopy(args[4]);code,report,seen,_=self.invoke_prepare(d,args)
            self.assertEqual(code,0);self.assertEqual(seen[0]['currentColdWitness']['mappingPolicy'],context)
            self.assertFalse(seen[0]['coldComplete']);self.assertTrue(seen[0]['coldRestored'])
            self.assertIn('failed cold remains failed',seen[0]['currentColdWitness']['qualification'])
            self.assertFalse(report['workloadVerified']);self.assertFalse(report['acceptance']);self.assertFalse(report['coldAccepted'])
            self.assertEqual(args[4],original)

    @unittest.skipUnless(os.name=='posix','POSIX real CLI/file metadata; mandatory strict default compatibility')
    def test_real_cli_strict_versioned_cold_preparation_keeps_legacy_context_and_no_grant(self):
        with tempfile.TemporaryDirectory() as d:
            args,_=self.preparation_fixture(d,configured=False)
            code,report,seen,_=self.invoke_prepare(d,args,mapping_mode='strict')
            self.assertEqual(code,0);self.assertTrue(report['complete'])
            self.assertNotIn('mappingPolicy',seen[0]['currentColdWitness']);self.assertNotIn('mappingPolicy',report)
            self.assertTrue(seen[0]['currentColdWitness']['afterFlowsVerified']);self.assertFalse(report['acceptance'])

    @unittest.skipUnless(os.name=='posix','POSIX real CLI/file metadata; mandatory historical strict-cold compatibility')
    def test_real_cli_configured_prepare_preserves_historical_strict_cold_without_inference(self):
        with tempfile.TemporaryDirectory() as d:
            args,_=self.preparation_fixture(d,configured=False)
            args[4]['mappingPolicyMode']='strict'
            code,report,seen,_=self.invoke_prepare(d,args)
            self.assertEqual(code,0);self.assertTrue(report['complete'])
            self.assertNotIn('mappingPolicy',seen[0]['currentColdWitness'])
            self.assertEqual(report['mappingPolicy']['mode'],'configured');self.assertFalse(report['acceptance'])

    @unittest.skipUnless(os.name=='posix','POSIX exact raw producer; mandatory explicit context refusal')
    def test_configured_recovery_requires_explicit_context_and_never_infers_policy_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            args,context=self.preparation_fixture(d)
            with self.assertRaises(ValueError):h.recovery_inputs(*args)
            result=h.recovery_inputs(*args,mapping_policy_context=context)
            self.assertEqual(result['currentColdWitness']['mappingPolicy'],context)
            for invalid in (False,{},h.strict_context(),dict(context,wan=True)):
                with self.subTest(context=invalid),self.assertRaises(ValueError):
                    h.recovery_inputs(*args,mapping_policy_context=invalid)

    @unittest.skipUnless(os.name=='posix','POSIX real CLI and canonical raw witness; mandatory pre-lock refusal')
    def test_real_cli_configured_cold_missing_invalid_or_tampered_policy_refuses_before_lock(self):
        for fault in ('missing-context','invalid-context','missing-witness','raw-hash','context-mismatch'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                args,_=self.preparation_fixture(d);cold=args[4]
                if fault=='missing-context':cold.pop('mappingPolicy')
                elif fault=='invalid-context':cold['mappingPolicy']['wan']=True
                elif fault=='missing-witness':cold.pop('mappingPolicyWitness')
                elif fault=='raw-hash':cold['mappingPolicyWitness']['info']['sha256']='0'*64
                else:cold['mappingPolicy']['allocationPolicy']['remap']=False
                with self.assertRaises(ValueError):self.invoke_prepare(d,args)
                self.last_prepare_target.assert_not_called()
                self.assertFalse((pathlib.Path(d)/'evidence').exists())

    @unittest.skipUnless(os.name=='posix','POSIX actual raw/sticky/source-token consumer; mandatory corruption refusal')
    def test_real_cli_configured_cold_rebuild_refuses_raw_state_sticky_boot_and_flow_drift(self):
        for fault in ('raw-state','sticky','boot','flow'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                args,_=self.preparation_fixture(d);cold=args[4];child=cold['children'][-1]
                if fault=='flow':
                    path=pathlib.Path(args[5]['path']).parent/child['label']/'raw.json'
                    value=json.loads(path.read_text());value['selected'][0]['wan']='r5599'
                    body=json.dumps(value).encode();path.write_bytes(body);child['rawSha256']=sha(body)
                else:
                    suffix={'raw-state':'-after-flows-sessions-0','sticky':'-sticky-after-flows','boot':'-closing-boot'}[fault]
                    run=next(r for r in cold['runs'] if r['label']==child['label']+suffix)
                    path=pathlib.Path(args[5]['path']).parent/(run['file']+'.stdout')
                    if fault=='boot':body=(BOOT+'\n').encode()
                    else:
                        value=json.loads(path.read_text())
                        if fault=='raw-state':value['sessions'][0]['ip']='10.64.99.99'
                        else:value['assignedAt'][next(iter(value['assignedAt']))]=0
                        body=json.dumps(value).encode()
                    path.write_bytes(body);run['stdoutSha256']=sha(body)
                    if fault in ('sticky','boot'):child['stickyRaw' if fault=='sticky' else 'bootRaw']['sha256']=sha(body)
                with self.assertRaises(ValueError):self.invoke_prepare(d,args)
                self.last_prepare_target.assert_not_called()
                self.assertFalse((pathlib.Path(d)/'evidence').exists())

    @unittest.skipUnless(os.name=='posix','POSIX raw phase/configuration correspondence; mandatory configured seal drift')
    def test_real_cli_configured_cold_state_policy_or_configuration_drift_is_not_adopted(self):
        for fault in ('state-witness','state-config','wrong-mode'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                args,_=self.preparation_fixture(d);child=args[4]['children'][-1]
                path=pathlib.Path(child['readyState']['path']);value=json.loads(path.read_text())
                if fault=='state-witness':value.pop('mappingPolicyWitness')
                elif fault=='state-config':value['snapshot']['config']+='unproved config\n'
                else:args[4]['mappingPolicy']={'schema':1,'mode':'strict'}
                body=json.dumps(value).encode();path.write_bytes(body);child['readyState']['sha256']=sha(body)
                with self.assertRaises(ValueError):self.invoke_prepare(d,args)
                self.last_prepare_target.assert_not_called()
                self.assertFalse((pathlib.Path(d)/'evidence').exists())

if __name__=='__main__':unittest.main()


@contextlib.contextmanager
def current_original_prepare_fixture(directory):
    """Real prepare/files/raw pins; synthetic SSH and independent-console inputs."""
    import peer_profile
    import lab_session
    root,profile,build=fixture(directory)
    put(root/'work/accel-ppp.conf',CONFIG_BODY)
    config=h.file_record(root/'work/accel-ppp.conf');module=h.file_record(root/'work/accel-ppp/build'/h.MODULE)
    _,plan=h.unit_cache_config(CONFIG_BODY)
    backup=put(root/'recovery/config',b'configuration backup');image=put(root/'recovery/image',b'stopped image')
    historical='11111111-bbbb-cccc-dddd-eeeeeeeeeeee'
    oldboot=put(root/'recovery/historical-boot',(historical+'\n').encode())
    recovery=dict(guestBootId=historical,bootRaw=oldboot,
        configBackup=h.bounded_hash(backup['path'],h.MAX_FILE),stoppedImageBackup=h.bounded_hash(image['path'],h.MAX_IMAGE),
        currentColdWitness=dict(guestBootId=historical),coldComplete=True,coldRestored=True)
    peer=dict(pid=55,start='123',parent=1,bootId=BOOT,configSha256=config['sha256'])
    capture=mock.Mock();capture.identity.return_value=peer
    out=pathlib.Path(directory)/'raw';out.mkdir()
    report={};vm=h.BoundedConsole(profile,out,report)
    f=dict(root=root,profile=profile,build=build,plan=plan,config=config,module=module,peer=peer,capture=capture,
        recovery=recovery,vm=vm,out=out,report=report,boots=[(BOOT+'\n').encode()]*2,consoleBoot=BOOT,consoleCalls=[],afterConsole=None)
    def transport(argv,**kwargs):
        if argv[-1]!='cat /proc/sys/kernel/random/boot_id':raise AssertionError('unexpected SSH command')
        if kwargs.get('timeout')!=60:raise AssertionError('existing SSH timeout changed')
        return subprocess.CompletedProcess(argv,0,f['boots'].pop(0),b'')
    def console(command,label):
        f['consoleCalls'].append((command,label))
        if command!='test "$(cat /proc/sys/kernel/random/boot_id)" = '+f['consoleBoot']:
            raise ValueError('independent console guest boot differs')
        if f['afterConsole'] is not None:f['afterConsole']()
    with (mock.patch.object(h,'host_identity',return_value=dict(bootId=BOOT)) as host,
          mock.patch.object(h.vm_boot,'capture',return_value=dict(pid=777,startTime=123)) as qemu,
          mock.patch.object(h,'peer_capture',return_value=capture),mock.patch.object(h,'read_configured_listeners'),
          mock.patch.object(h,'loaded_module',return_value=dict(file=module)),
          mock.patch.object(h.vm_boot,'image_openers',return_value=[]) as openers,
          mock.patch.object(peer_profile,'ORIGINAL_CONFIG',config['sha256']),
          mock.patch.object(peer_profile,'MANAGED_CONFIG',plan['candidateSha256']),
          mock.patch.object(peer_profile,'ORIGINAL_MODULE',module['sha256']),
          mock.patch.object(lab_session.subprocess,'run',side_effect=transport),
          mock.patch.object(vm,'console',side_effect=console)):
        f.update(host=host,qemu=qemu,openers=openers)
        f['prepare']=lambda **kw:h.prepare_report(profile,{'sha256':'a'*64},build,{},recovery,vm,mock.Mock(),unit_cache=plan,**kw)
        yield f


class CurrentOriginalReadinessTests(unittest.TestCase):
    def test_actual_prepare_keeps_historical_boot_and_retains_fresh_ssh_console_closing(self):
        with tempfile.TemporaryDirectory() as d,current_original_prepare_fixture(d) as f:
            original=copy.deepcopy(f['recovery']);v=f['prepare'](current_original_readiness=True)
            self.assertEqual(f['recovery'],original)
            self.assertEqual(v['historicalPreparationGuestBootId'],original['guestBootId'])
            self.assertEqual(v['currentColdWitness'],original['currentColdWitness'])
            self.assertEqual(v['guestBootId'],BOOT);self.assertNotIn('currentRollbackWitness',v)
            w=v['currentOriginalReadinessWitness']
            self.assertTrue(w['complete']);self.assertTrue(w['consoleVerified'])
            for key in ('acceptance','coldAccepted','rollbackProved','workloadVerified'):self.assertFalse(w[key])
            self.assertTrue(w['fullWorkloadRequiredBeforeExchange'])
            self.assertEqual([r['label'] for r in f['report']['runs']],
                ['peer-current-original-opening-boot','peer-current-original-closing-boot'])
            for key in ('openingBoot','closingBoot'):
                pin=w[key];self.assertEqual(h.read_file(pin['path'],1024)[1],pin)
                self.assertEqual(pathlib.Path(pin['path']).read_bytes(),(BOOT+'\n').encode())
            self.assertEqual(f['consoleCalls'],[('test "$(cat /proc/sys/kernel/random/boot_id)" = '+BOOT,'peer-prepare-console')])
            self.assertEqual(h.file_record(f['config']['path']),f['config'])
            self.assertEqual(h.file_record(f['module']['path']),f['module'])
            self.assertEqual(list((f['root']/'work').glob('.bm-peer-trial-*.slot')),[])

    def test_noncanonical_missing_extra_or_oversized_opening_boot_never_reaches_console(self):
        for body in (b'',BOOT.encode(),(BOOT.upper()+'\n').encode(),(BOOT+'\nextra\n').encode(),b'x'*1025):
            with self.subTest(body=body[:80]),tempfile.TemporaryDirectory() as d,current_original_prepare_fixture(d) as f:
                f['boots'][0]=body
                with self.assertRaises(ValueError):f['prepare'](current_original_readiness=True)
                self.assertEqual(f['consoleCalls'],[])
                self.assertEqual(h.file_record(f['config']['path']),f['config'])
                self.assertEqual(len(f['report']['runs']),1)

    def test_independent_console_and_final_guest_drift_refuse_without_staging(self):
        for fault in ('console','closing'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_original_prepare_fixture(d) as f:
                other='22222222-bbbb-cccc-dddd-eeeeeeeeeeee'
                if fault=='console':f['consoleBoot']=other
                else:f['boots'][1]=(other+'\n').encode()
                with self.assertRaises(ValueError):f['prepare'](current_original_readiness=True)
                self.assertEqual(len(f['report']['runs']),1 if fault=='console' else 2)
                self.assertEqual(h.file_record(f['config']['path']),f['config'])
                self.assertEqual(list((f['root']/'work').glob('.bm-peer-trial-*.slot')),[])

    def test_exact_original_config_module_plan_and_peer_are_required(self):
        import peer_profile
        for fault in ('config','candidate','module','peer','rollback','configured','truthy'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_original_prepare_fixture(d) as f:
                with contextlib.ExitStack() as stack:
                    if fault=='config':stack.enter_context(mock.patch.object(peer_profile,'ORIGINAL_CONFIG','0'*64))
                    elif fault=='candidate':stack.enter_context(mock.patch.object(peer_profile,'MANAGED_CONFIG','0'*64))
                    elif fault=='module':stack.enter_context(mock.patch.object(peer_profile,'ORIGINAL_MODULE','0'*64))
                    elif fault=='peer':f['peer']['configSha256']='0'*64
                    elif fault=='rollback':f['recovery']['currentRollbackWitness']={}
                    kw=dict(current_original_readiness=1 if fault=='truthy' else True)
                    if fault=='configured':kw['mapping_policy']='configured'
                    with self.assertRaises(ValueError):f['prepare'](**kw)
                self.assertEqual(f['report']['runs'],[])

    def test_physical_backups_module_config_and_host_epochs_are_bookended(self):
        for fault in ('host','qemu','peer','config','module','backup','image-opener'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_original_prepare_fixture(d) as f:
                def drift():
                    if fault=='host':f['host'].return_value=dict(bootId='foreign')
                    elif fault=='qemu':f['qemu'].return_value=dict(pid=778,startTime=124)
                    elif fault=='peer':f['capture'].identity.return_value=dict(f['peer'],start='124')
                    elif fault=='config':pathlib.Path(f['config']['path']).write_bytes(CONFIG_BODY+b'# drift\n')
                    elif fault=='module':pathlib.Path(f['module']['path']).write_bytes(b'foreign module')
                    elif fault=='backup':pathlib.Path(f['recovery']['configBackup']['path']).write_bytes(b'foreign backup')
                    else:f['openers'].return_value=[{'pid':44}]
                f['afterConsole']=drift
                with self.assertRaises(ValueError):f['prepare'](current_original_readiness=True)
                self.assertEqual(list((f['root']/'work').glob('.bm-peer-trial-*.slot')),[])

    def test_default_prepare_uses_historical_console_without_new_reads(self):
        with tempfile.TemporaryDirectory() as d,current_original_prepare_fixture(d) as f:
            f['consoleBoot']=f['recovery']['guestBootId']
            v=f['prepare']()
            self.assertEqual(v['guestBootId'],f['recovery']['guestBootId'])
            self.assertNotIn('currentOriginalReadinessWitness',v)
            self.assertNotIn('historicalPreparationGuestBootId',v)
            self.assertEqual(f['report']['runs'],[]);f['openers'].assert_not_called()
