"""Fixed capture-profile provenance regressions; synthetic fixtures grant no native/live metrics."""
import copy
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import notify_source_fork as fork
import notify_selected_socket as selected
import notify_source_capture as capture
import notify_source_fork_probe as probe
import notify_finite_delivery as finite
from test_notify_source_fork import replay as fork_replay,line,trace
from test_notify_selected_socket import replay as selected_replay,send,holder
import test_notify_finite_delivery as finite_tests

COMPLEMENT='all-minus-epoll_pwait'

class CaptureProfileTests(unittest.TestCase):
    def test_only_two_typed_profiles_preserve_historical_default_and_every_other_flag(self):
        self.assertEqual(fork.profile_flags(),fork.PROFILE)
        expected=tuple('trace=!epoll_pwait' if v=='trace=all' else v for v in fork.PROFILE)
        self.assertEqual(fork.profile_flags(COMPLEMENT),expected)
        self.assertEqual(fork.profile_flags(COMPLEMENT,socket_annotations=True),(*expected,'-yy'))
        for value in ('trace=!epoll_pwait','all-minus-epoll_pwait2','',None,True,1,[],{}):
            with self.subTest(value=value),self.assertRaises(ValueError):fork.profile_flags(value)
        for value in (None,1,'true'):
            with self.assertRaises(ValueError):fork.profile_flags(socket_annotations=value)

    def test_fork_actual_profile_is_recorded_and_excluded_call_cannot_be_relabelled(self):
        raw=trace();old=fork_replay(raw);new=fork_replay(raw,capture_profile=COMPLEMENT)
        self.assertEqual(old['profile'],list(fork.PROFILE));self.assertNotIn('captureProfile',old)
        self.assertEqual(new['profile'],list(fork.profile_flags(COMPLEMENT)));self.assertEqual(new['captureProfile'],COMPLEMENT)
        import test_notify_selected_socket as historical
        retained=historical.SelectedFdHexAnnotationTests().native_bytes();initial=json.loads(retained['start']);stored=json.loads(retained['ledger'])
        actual=fork.replay(retained['trace'],root_pid=initial['rootPid'],root_epoch=initial['rootEpoch'],run_id=stored['runId'],selected_fd=initial['selectedFd'],socket_annotations=True)
        self.assertEqual(actual,stored) # Entire stored ledger (closed native run, local paths replaced by same-length placeholders), with no normalization or relabel.
        explicit=fork.replay(retained['trace'],root_pid=initial['rootPid'],root_epoch=initial['rootEpoch'],run_id=stored['runId'],selected_fd=initial['selectedFd'],socket_annotations=True,capture_profile='all')
        self.assertEqual(explicit,stored)
        self.assertEqual(old['calls'],new['calls']);self.assertEqual(old['rawSha256'],new['rawSha256'])
        raw=line(101,'epoll_pwait(7<anon_inode:[eventpoll]>, [], 1, 30, NULL, 8) = 0 <0.030000>')+trace()
        self.assertTrue(fork_replay(raw)['parserComplete'])
        refused=fork_replay(raw,capture_profile=COMPLEMENT)
        self.assertFalse(refused['parserComplete']);self.assertTrue(refused['censored'])
        self.assertIn('excluded syscall present in declared capture profile',[e['reason'] for e in refused['errors']])

    def test_selected_legacy_default_and_complement_keep_the_same_exact_frames(self):
        raw=send()+send(fd=17)
        old=selected_replay(raw);new=selected_replay(raw,capture_profile=COMPLEMENT)
        self.assertEqual(old['profile'],list(selected.PROFILE));self.assertNotIn('captureProfile',old)
        self.assertEqual(new['captureProfile'],COMPLEMENT)
        self.assertTrue(old['qualifiedLedgerAvailable']);self.assertTrue(new['qualifiedLedgerAvailable'])
        self.assertEqual(old['frames'],new['frames']);self.assertEqual(old['allWriteAttempts'],new['allWriteAttempts'])
        self.assertEqual(new['profile'],list(fork.profile_flags(COMPLEMENT,socket_annotations=True)))
        for key in ('sourceComplete','continuousAbsenceQualified','exclusiveWriterQualified','acceptance'):
            self.assertIs(new[key],False)
        self.assertIsNone(new['deliveryDrop']);self.assertIsNone(new['globalBacklog'])

    def test_both_profiles_keep_real_missing_lf_and_capture_cap_refusals(self):
        from wire_producer import MAX_RECORD_BYTES
        for profile in fork.CAPTURE_PROFILES:
            for raw in (send()[:-1],b'x'*(MAX_RECORD_BYTES+1)):
                with self.subTest(profile=profile,bytes=len(raw)):
                    value=selected_replay(raw,capture_profile=profile)
                    self.assertFalse(value['qualifiedLedgerAvailable']);self.assertTrue(value['censored'])
                    self.assertFalse(value['forkParserComplete']);self.assertTrue(value['forkCensored'])
                    self.assertIn(value['forkErrors'],[['pending physical record'],['encoded record byte cap exceeded']])
                    self.assertEqual(value['frames'],[]);self.assertEqual(value['allWriteAttempts'],[])

    def test_unknown_and_partial_selected_write_refuse_in_both_profiles(self):
        unknown=line(101,'syscall_0x7fff(0, 0, 0, 0, 0, 0) = -1 ENOSYS (Function not implemented) <0.000001>')+send()
        for profile in fork.CAPTURE_PROFILES:
            value=selected_replay(unknown,capture_profile=profile)
            self.assertFalse(value['qualifiedLedgerAvailable'])
            self.assertIn({'reason':'unknown potentially relevant syscall','physicalOrdinals':[1]},value['errors'])
            for returned in (0,1,-1):
                with self.subTest(profile=profile,returned=returned):self.assertFalse(selected_replay(send(returned=returned),capture_profile=profile)['qualifiedLedgerAvailable'])

    def test_profile_never_waives_holder_epoch_or_actual_interval(self):
        for profile in fork.CAPTURE_PROFILES:
            closing=holder(closing=True);closing['holders'][0]['startTicks']='9999'
            with self.assertRaises(ValueError):selected_replay(capture_profile=profile,closing=closing)
            with self.assertRaises(ValueError):selected_replay(capture_profile=profile,interval=[[50,0],[56,999999999]])
            with self.assertRaises(ValueError):selected_replay(capture_profile=profile,root_epoch={'boot':'wrong','pid':101,'start_ticks':1010})

    def test_supervisor_changes_only_exact_selector_and_preserves_ownership_protocol(self):
        old=capture.fork_supervisor(selected_socket_ledger=True)
        new=capture.fork_supervisor(selected_socket_ledger=True,capture_profile=COMPLEMENT)
        self.assertEqual(new.replace('trace=!epoll_pwait','trace=all'),old)
        self.assertEqual(new.count('trace=!epoll_pwait'),1)
        self.assertIn("'-f','-q','-I','1'",new);self.assertIn("'-yy'",new)
        self.assertNotIn('trace-fds',new)
        args=['/tmp/bm-rig-transition-123-source-witness','101','5','a'*32,'7','1010']
        generated=capture.source_program('a'*32,args,fork_diagnostic=True,selected_socket_ledger=True,capture_profile=COMPLEMENT)
        self.assertIn(b'trace=!epoll_pwait',generated)
        for key in ('watchdogReaped','signalHelperReaped','tracerGone','recordingFinished'):
            self.assertIn(key.encode(),generated)

    def test_unknown_or_nonfork_profile_refuses_before_owned_launch(self):
        args=['/tmp/bm-rig-transition-123-source-witness','101','5','a'*32,'7','1010']
        for profile,forked in (('unknown',True),(COMPLEMENT,False)):
            with patch.object(capture.launcher,'owned_launch') as launch,self.assertRaises(ValueError):
                capture.source_launch('a'*32,args,b'neverexecuted',fork_diagnostic=forked,capture_profile=profile)
            launch.assert_not_called()
        with patch.object(probe.producer,'_prepare_qualification') as prepare,self.assertRaises(ValueError):
            probe.qualify('unused','unused',source_manifest='unused',source_manifest_sha256='0'*64,loader='unused',libgcc='unused',capture_profile=COMPLEMENT)
        prepare.assert_not_called()

    def formatter(self,profile):
        report,values,put=finite_tests.SelectedNativeReplayTests().fixture()
        if profile!='all':
            report['captureProfile']=profile;report['profile']=list(fork.profile_flags(profile,socket_annotations=True))
            row=report['runs'][0];row['execution']['argv'][4:-4]=report['profile']
            stored=json.loads(values[row['ledger']['path']]);stored['profile']=report['profile'];stored['captureProfile']=profile
            row['ledger']=put('ledger',stored)
        return report,values,put

    def test_native_formatter_requires_report_raw_ledger_and_actual_argv_same_profile(self):
        for profile in fork.CAPTURE_PROFILES:
            report,values,put=self.formatter(profile)
            proof=finite.native_formatter(report,lambda pin,cap:values[pin['path']],capture_profile=profile)
            self.assertTrue(proof['nativeFormatterReplayed']);self.assertFalse(proof['guestKernelQualified'])
        for fault in ('report','argv','ledger','unknown'):
            report,values,put=self.formatter(COMPLEMENT);row=report['runs'][0]
            if fault=='report':report['profile']=list(selected.PROFILE)
            elif fault=='argv':row['execution']['argv'][4:-4]=list(selected.PROFILE)
            elif fault=='ledger':
                stored=json.loads(values[row['ledger']['path']]);stored['profile']=list(selected.PROFILE);stored['captureProfile']='all';row['ledger']=put('ledger',stored)
            else:report['captureProfile']='unknown'
            with self.subTest(fault=fault),self.assertRaises(ValueError):finite.native_formatter(report,lambda pin,cap:values[pin['path']],capture_profile=COMPLEMENT)

    def test_native_invocation_requires_exact_explicit_complement_cli_and_current_report(self):
        with tempfile.TemporaryDirectory() as directory:
            report,book,spec,values,argv=finite_tests.SelectedNativeReplayTests().invocation(pathlib.Path(directory))
            self.assertEqual(finite.native_invocation(report,book,spec,lambda pin,cap:values[pin['path']]),argv)
            report['captureProfile']=COMPLEMENT;argv.extend(['--capture-profile',COMPLEMENT]);book['namespaceStartup']['observedExec']['argv']=argv.copy()
            pin=spec['report'];values[pin['path']]=(json.dumps(report,separators=(',',':'))+'\n').encode()
            # Fixture-only descriptor update; native invocation still requires its actual wrapper/report bytes.
            pin['bytes']=len(values[pin['path']]);pin['sha256']=finite.sha(values[pin['path']]);book['nativeFormatterReport']=pin
            self.assertEqual(finite.native_invocation(report,book,spec,lambda pin,cap:values[pin['path']],capture_profile=COMPLEMENT),argv)
            for fault in ('missing','different','duplicate'):
                saved=argv.copy();observed=book['namespaceStartup']['observedExec']['argv']
                if fault=='missing':argv[-2:]=[]
                elif fault=='different':argv[-1]='all'
                else:argv.extend(['--capture-profile',COMPLEMENT])
                observed[:]=argv
                with self.subTest(fault=fault),self.assertRaises(ValueError):finite.native_invocation(report,book,spec,lambda pin,cap:values[pin['path']],capture_profile=COMPLEMENT)
                argv[:]=saved;observed[:]=saved

    def test_live_composition_rejects_profile_or_selector_mismatch_before_replay(self):
        from test_notify_composition import SelectedPublicationTests
        import notify_composition as composition
        with tempfile.TemporaryDirectory() as directory:
            fixture=SelectedPublicationTests();root=pathlib.Path(directory);owner=fixture.owner(root);row,pins=fixture.full_source(root,owner)
            result=composition.selected_source(owner,row)
            self.assertEqual(result['ledger']['captureProfile'],COMPLEMENT)
            for change in ({'captureProfile':'all'},{'captureProfile':'unknown'},{'profile':{'fullByteFlags':list(selected.PROFILE),'syscalls':'all','traceFdFilter':False}}):
                changed=copy.deepcopy(row);changed.update(change)
                with self.subTest(change=change),self.assertRaises(ValueError):composition.selected_source(owner,changed)

if __name__=='__main__':unittest.main()
