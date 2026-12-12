"""Original ordinary admission uses real private files and strict full raw joins."""
import contextlib
import copy
import io
import pathlib
import runpy
import tempfile
import unittest
import sys
from types import SimpleNamespace
from unittest import mock

import host_peer as h
import peer_profile as p
from test_peer_profile import BOOT,current_fixture,close_current_fixture,json_file


@unittest.skipUnless(__import__('os').name=='posix','independent native copies require POSIX')
class OriginalOrdinaryProfileTests(unittest.TestCase):
    def stage(self,f):
        # Only the live process/VM identity boundary is synthetic. Copies, native
        # metadata, config/module hashes and full state/flow JSON are real files.
        with mock.patch('topology_owned_boot.OriginalPeerIdentityGuard') as guard:
            guard.return_value.initial_boot=BOOT
            guard.return_value.expected=dict(config=f['config'],module=f['module'])
            return h.stage_original_peer(f['profile'],f['request'],f['requestPin'],f['build'],f['buildPin'],
                f['report'],f['save'],f['vm'],mock.Mock(),77)[0]

    def test_staging_is_independent_backup_only_never_peer_mutation(self):
        with tempfile.TemporaryDirectory() as d,current_fixture(d,original_profile=True) as f:
            with mock.patch.object(h,'exchange_at',side_effect=AssertionError('no exchange')),\
                    mock.patch.object(h,'pidfd_stop',side_effect=AssertionError('no stop')):
                desc=self.stage(f)
            self.assertFalse(desc['managedProfile']);self.assertNotIn('unitCachePlan',desc)
            self.assertEqual(h.file_record(f['config']['path']),f['config'])
            self.assertEqual(h.file_record(f['module']['path']),f['module'])
            for key,live in (('configBackup',f['config']),('moduleBackup',f['module'])):
                saved=desc['normalUndo'][key]
                self.assertNotEqual(saved['inode'],live['inode'])
                self.assertEqual(pathlib.Path(saved['path']).read_bytes(),pathlib.Path(live['path']).read_bytes())
            self.assertEqual(list((f['root']/'work').glob('.bm-peer-trial-*.slot')),[])
            self.assertNotIn('trialMode',f['report'])

    def test_full_original_profile_is_ordinary_only_and_offline(self):
        with tempfile.TemporaryDirectory() as d,current_fixture(d,original_profile=True) as f:
            self.stage(f);pin=close_current_fixture(f)
            with mock.patch.object(h,'host_identity',side_effect=AssertionError('offline means no host read')):
                loaded=p.load_ordinary_profile(pin['path'],pin['sha256'],f['profile'])
                for loader in (p.load_managed_profile,p.load_rollback_profile,p.load_qualification):
                    with self.assertRaises(ValueError):loader(pin['path'],pin['sha256'],f['profile'])
            self.assertTrue(loaded['ordinaryOriginal']);self.assertFalse(loaded['recoveryOnly'])
            self.assertEqual(loaded['baseline']['snapshot']['boot'].strip(),BOOT)
            self.assertEqual(f['report']['workload']['beforeForwarding']['flows'],2000)

    def test_missing_or_forged_full_witness_cannot_be_promoted_by_booleans(self):
        for fault in ('flow','sticky','boot','managed','undo','request','cleanup','kind'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_fixture(d,original_profile=True) as f:
                desc=self.stage(f);close_current_fixture(f);r=f['report']
                if fault=='flow':r['workload']['beforeForwarding']['flows']=1999
                if fault=='sticky':r['workload']['before']['stickyProof']['storedChoices']=999
                if fault=='boot':
                    state=copy.deepcopy(f['reference']);state['snapshot']['boot']='foreign\n'
                    r['workload']['before-after-flows']['state']=json_file(f['directory']/'foreign-state.json',state)
                if fault=='managed':r['managedProfile']=True
                if fault=='undo':pathlib.Path(desc['normalUndo']['configBackup']['path']).write_bytes(b'foreign')
                if fault=='request':f['request']['case']=h.CURRENT_PEER_CASE+'-request';r['inputs']['currentRequest']=json_file(f['directory']/'request.json',f['request'])
                if fault=='cleanup':r['workloadChildCleanupBeforeUnlock']['stopped']=False
                if fault=='kind':r['profileKind']='managed'
                pin=json_file(f['journal'],r)
                with self.assertRaises(ValueError):p.load_ordinary_profile(pin['path'],pin['sha256'],f['profile'])

    def test_saved_guard_refuses_new_peer_qemu_or_undo_epoch_instead_of_adopting(self):
        for fault in ('peer-start','qemu','host','undo-inode','config-inode','boot'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_fixture(d,original_profile=True) as f:
                desc=self.stage(f);pin=close_current_fixture(f)
                loaded=p.load_ordinary_profile(pin['path'],pin['sha256'],f['profile'])
                guard=p.OrdinaryPeerProfileGuard(f['vm'],loaded,77)
                with mock.patch('rig_runner.verify_target_lock'):
                    guard.verify('before')
                    if fault=='peer-start':f['capture'].identity.return_value=dict(f['request']['peerIdentity'],start='124')
                    elif fault=='qemu':h.vm_boot.capture.return_value=dict(pid=889,start='112')
                    elif fault=='host':h.host_identity.return_value=dict(bootId='foreign')
                    elif fault=='boot':f['vm'].read.return_value=b'11111111-2222-3333-4444-555555555555\n'
                    else:
                        path=pathlib.Path(desc['normalUndo']['configBackup']['path'] if fault=='undo-inode' else f['config']['path'])
                        body=path.read_bytes();replacement=path.with_name(path.name+'.replacement')
                        replacement.write_bytes(body);replacement.chmod(path.stat().st_mode & 0o7777);replacement.replace(path)
                    with self.assertRaises(ValueError):guard.verify('after')

    def test_original_request_and_managed_request_are_not_interchangeable(self):
        with tempfile.TemporaryDirectory() as d,current_fixture(d,original_profile=True) as f:
            h.current_request(f['request'],f['profile'],original=True)
            with self.assertRaises(ValueError):h.current_request(f['request'],f['profile'])
            for key,value in (('rootApproved',False),('currentJobsReviewed',False),('noActiveJobs',False)):
                request=copy.deepcopy(f['request']);request[key]=value
                with self.assertRaises(ValueError):h.current_request(request,f['profile'],original=True)

    def test_real_parser_exposes_original_phase_and_rejects_cache_or_incomplete_scope_pre_io(self):
        main=runpy.run_path(str(pathlib.Path(__file__).with_name('host-peer.py')))['main']
        with contextlib.redirect_stdout(io.StringIO()) as output,self.assertRaises(SystemExit) as exit:
            main(['--help'])
        self.assertEqual(exit.exception.code,0);self.assertIn('qualify-original',output.getvalue())
        with mock.patch.object(h,'read_file',side_effect=AssertionError('no input read before scope validation')):
            for extra in ([],['--unit-cache-500','--verify-workload']):
                with self.assertRaises(ValueError):main(['--phase','qualify-original','--profile','/unused/profile.json',*extra])

    def test_real_endurance_job_admits_original_only_in_explicit_normal_mode(self):
        from test_endurance_job import EnduranceJobTests
        main=runpy.run_path(str(pathlib.Path(__file__).with_name('endurance-job.py')))['main']
        for mode,wanted in (('normal-operation','ordinary admission'),('recovery','managed admission')):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=pathlib.Path(d);args,profile,script,pin=EnduranceJobTests().job_inputs(root)
                managed=mock.Mock(side_effect=ValueError('managed admission'))
                ordinary=mock.Mock(side_effect=ValueError('ordinary admission'))
                with mock.patch.dict(sys.modules,peer_profile=SimpleNamespace(
                        load_managed_profile=managed,load_ordinary_profile=ordinary)),\
                        mock.patch.dict(main.__globals__,load_profile=lambda _:dict(role='scale',profilePath=str(profile)),
                            source_snapshot=lambda _:(script,{})),\
                        mock.patch('subprocess.Popen',side_effect=AssertionError('no controller before admission')):
                    with self.assertRaisesRegex(ValueError,wanted):
                        main(args+['--operation-mode',mode,'--peer-profile',pin['path'],'--peer-profile-sha256',pin['sha256']])
                self.assertEqual(ordinary.call_count,1 if mode=='normal-operation' else 0)
                self.assertEqual(managed.call_count,1 if mode=='recovery' else 0)
                self.assertFalse((root/'job').exists())

    def test_qualification_constructor_refuses_same_body_replacement_before_workload(self):
        for key in ('config','module'):
            with self.subTest(key=key),tempfile.TemporaryDirectory() as d,current_fixture(d,original_profile=True) as f:
                desc=self.stage(f)
                path=pathlib.Path(f[key]['path']);replacement=path.with_name(path.name+'.replacement')
                replacement.write_bytes(path.read_bytes());replacement.chmod(path.stat().st_mode & 0o7777)
                replacement.replace(path)
                expected=dict(config=f['config'],module=f['module']);expected[key]=h.file_record(path)
                self.assertNotEqual(expected[key]['inode'],f[key]['inode'])
                with mock.patch('topology_owned_boot.OriginalPeerIdentityGuard') as guard:
                    guard.return_value.initial_boot=BOOT;guard.return_value.expected=expected
                    with self.assertRaisesRegex(ValueError,'constructor adopted'):
                        h.OriginalQualificationGuard(f['vm'],77,desc,f['report'])


if __name__=='__main__':unittest.main()
