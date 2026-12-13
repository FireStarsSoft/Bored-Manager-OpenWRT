"""Physical parser/lineage negatives; no native coverage grant."""
import copy
import unittest

import notify_source_fork as fork
from wire_producer import Limits

RUN='a'*32
EPOCH=dict(boot='test',pid=101,start_ticks=123)


def line(pid,text):return (str(pid)+'  1.000001 '+text+'\n').encode()


def replay(raw,**kwargs):return fork.replay(raw,root_pid=101,root_epoch=copy.deepcopy(EPOCH),run_id=RUN,selected_fd=9,**kwargs)


def trace():
    return b''.join((line(101,'clone(child_stack=NULL, flags=SIGCHLD) = 102 <0.000001>'),
        line(102,'write(17, "\\x61", 1) = 1 <0.000001>'),line(102,'exit_group(0) = ?'),line(102,'+++ exited with 0 +++')))


class ForkLedgerTests(unittest.TestCase):
    def test_opt_in_annotation_profile_preserves_numeric_fd_and_raw_call(self):
        raw=line(101,'write(17<UNIX-STREAM:[10100->20200]>, "\\x61", 1) = 1 <0.000001>')
        old=replay(raw);value=replay(raw,socket_annotations=True)
        self.assertIsNone(old['writeAttempts'][0]['fd']);self.assertEqual(value['writeAttempts'][0]['fd'],17)
        self.assertEqual(value['profile'],[*fork.PROFILE,'-yy']);self.assertEqual(old['profile'],list(fork.PROFILE))
        self.assertEqual(value['calls'][0]['arguments'],'17<UNIX-STREAM:[10100->20200]>, "\\x61", 1')
        self.assertEqual(value['rawSha256'],fork.sha(raw));self.assertFalse(value['descriptorHistoryQualified'])

    def test_socket_annotation_option_requires_exact_boolean(self):
        for value in (1,None,'true'):
            with self.subTest(value=value),self.assertRaises(ValueError):replay(trace(),socket_annotations=value)

    def test_child_alias_is_observed_without_socket_or_noninterference_grant(self):
        value=replay(trace());self.assertTrue(value['parserComplete']);self.assertTrue(value['taskLineageQualified']);self.assertTrue(value['taskClosureQualified'])
        self.assertEqual(len(value['tasks']),2);attempt=value['writeAttempts'][0]
        self.assertEqual(attempt['taskPid'],102);self.assertEqual(attempt['fd'],17)
        self.assertFalse(attempt['rootTask']);self.assertFalse(attempt['selectedFdNumberEqual']);self.assertFalse(attempt['selectedSocketIdentityKnown'])
        self.assertIsNone(value['selectedDescendantAttempts'])
        for flag in ('descriptorHistoryQualified','finiteDescendantNoninterferenceQualified','sourceComplete','exclusiveWriterQualified','peerSocketQualified','acceptance'):
            self.assertIs(value[flag],False,flag)
        self.assertIsNone(value['deliveryDrop']);self.assertIsNone(value['globalBacklog'])

    def test_child_before_printed_birth_and_short_terminal_resolve_without_proc_ticks(self):
        raw=line(102,'+++ exited with 0 +++')+line(101,'fork() = 102 <0.000001>')
        value=replay(raw);self.assertTrue(value['taskClosureQualified']);self.assertIsNone(value['tasks'][1]['startTicks'])

    def test_unfinished_resumed_are_paired_per_task_with_physical_hashes(self):
        raw=line(101,'clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>')
        raw+=line(102,'write(9, "\\x61", 1 <unfinished ...>')
        raw+=line(101,'<... clone resumed>) = 102 <0.000010>')
        raw+=line(102,'<... write resumed>) = 1 <0.000020>')+line(102,'+++ exited with 0 +++')
        value=replay(raw);self.assertTrue(value['taskClosureQualified']);self.assertEqual(value['physicalRecords'],5)
        self.assertEqual(value['pairedLogicalRecords'],2);self.assertEqual(value['writeAttempts'][0]['physicalOrdinals'],[2,4])
        self.assertEqual(value['writeAttempts'][0]['physicalSha256'],[fork.sha(raw.splitlines(keepends=True)[n-1]) for n in (2,4)])

    def test_parent_and_child_streams_remain_distinct(self):
        value=replay(line(101,'write(9, "\\x61", 1) = 1 <0.000001>')+trace())
        self.assertNotEqual(value['writeAttempts'][0]['taskIdentity'],value['writeAttempts'][1]['taskIdentity'])

    def test_exact_birth_restart_preserves_both_records_and_creates_only_completed_child(self):
        raw=line(101,'clone(child_stack=NULL, flags=SIGCHLD) = ? ERESTARTNOINTR (To be restarted) <0.000001>')
        raw+=line(101,'--- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED} ---')
        raw+=line(101,'clone(child_stack=NULL, flags=SIGCHLD) = 102 <0.000001>')+line(102,'+++ exited with 0 +++')
        value=replay(raw);self.assertTrue(value['taskClosureQualified']);self.assertEqual(len(value['tasks']),2)
        self.assertEqual(value['physicalRecords'],4);self.assertEqual(value['rawSha256'],fork.sha(raw))
        first,completed=value['calls'];self.assertEqual(first['continuedByPhysicalOrdinals'],[3])
        self.assertEqual(completed['restartPhysicalOrdinals'],[1]);self.assertEqual(completed['restartPhysicalSha256'],[fork.sha(raw.splitlines(keepends=True)[0])])
        self.assertTrue(all(c['semantics']=='unknown' for c in value['calls']))
        self.assertFalse(value['descriptorHistoryQualified']);self.assertFalse(value['sourceComplete'])

    def test_birth_restart_missing_mismatched_repeated_or_intervening_own_call_refuses(self):
        first=line(101,'clone(child_stack=NULL, flags=SIGCHLD) = ? ERESTARTNOINTR (To be restarted) <0.000001>')
        last=line(101,'clone(child_stack=NULL, flags=SIGCHLD) = 102 <0.000001>')+line(102,'+++ exited with 0 +++')
        cases=(first,first+last.replace(b'flags=SIGCHLD',b'flags=CLONE_FILES|SIGCHLD'),first+first+last,
               first+line(101,'getpid() = 101 <0.000001>')+last,
               first+last.replace(b'clone(',b'fork('),first.replace(b'ERESTARTNOINTR',b'ERESTARTSYS')+last)
        for raw in cases:
            with self.subTest(raw=raw):
                value=replay(raw);self.assertFalse(value['taskLineageQualified']);self.assertEqual(value['rawSha256'],fork.sha(raw))

    def test_partial_failed_and_zero_attempts_are_never_erased(self):
        raw=line(101,'fork() = 102 <0.000001>')
        for returned in ('2','0','-1 EBADF (Bad file descriptor)'):
            raw+=line(102,'write(9, "\\x61\\x62\\x63", 3) = '+returned+' <0.000001>')
        value=replay(raw+line(102,'+++ exited with 0 +++'))
        self.assertEqual([w['returnValue'] for w in value['writeAttempts']],[2,0,-1]);self.assertTrue(value['taskClosureQualified'])

    def test_unclassified_fd_and_async_calls_stay_unknown_without_hiding_raw(self):
        raw=line(101,'fork() = 102 <0.000001>')
        for text in ('dup(9) = 17','io_uring_enter(4, 1, 0, 0, NULL, 8) = 1','getpid() = 102'):
            raw+=line(102,text+' <0.000001>')
        value=replay(raw+line(102,'+++ exited with 0 +++'))
        self.assertTrue(value['taskClosureQualified']);self.assertEqual(len(value['records']),5)
        self.assertEqual([r['classification'] for r in value['unknownOperations']],['fd-operation','async-operation','unclassified'])
        self.assertTrue(all(r['semantics']=='unknown' for r in value['calls']))

    def test_sharing_is_observed_but_descriptor_history_remains_unknown(self):
        value=replay(trace().replace(b'flags=SIGCHLD',b'flags=CLONE_FILES|SIGCHLD'))
        self.assertTrue(value['taskLineageQualified']);self.assertFalse(value['descriptorHistoryQualified'])

    def test_missing_terminal_does_not_change_grammar_to_complete_closure(self):
        value=replay(trace().replace(line(102,'+++ exited with 0 +++'),b''))
        self.assertTrue(value['parserComplete']);self.assertFalse(value['taskClosureQualified']);self.assertEqual(len(value['liveOrUnclosedTasks']),1)

    def test_bad_lineage_and_pairing_refuse(self):
        cases=(b'',trace()+line(102,'write(9, "\\x61", 1) = 1 <0.000001>'),line(102,'write(9, "\\x61", 1) = 1 <0.000001>'),
            trace()+line(101,'fork() = 102 <0.000001>'),
            line(101,'clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD) = 102 <0.000001>')+line(102,'+++ exited with 0 +++'),
            line(101,'fork() = 102 <0.000001>')+line(102,'read(5,  <unfinished ...>')+line(101,'<... read resumed>"", 0) = 0 <0.000001>'),
            line(101,'fork() = 102 <0.000001>')+line(102,'read(5,  <unfinished ...>')+line(102,'+++ exited with 0 +++'),
            line(101,'fork() = 102 <0.000001>')+line(102,'<... read resumed>"", 0) = 0 <0.000001>'),
            line(101,'strace: Process 102 detached'),
            b'[pid 101] 1.000001 fork() = 102 <0.000001>\n',b'not a trace\n')
        for raw in cases:
            with self.subTest(raw=raw):self.assertFalse(replay(raw)['taskLineageQualified'])

    def test_total_task_cap_accepts_root_and_exactly_63_children(self):
        raw=b''.join(line(101,'fork() = '+str(pid)+' <0.000001>')+line(pid,'+++ exited with 0 +++') for pid in range(200,263))
        value=replay(raw);self.assertTrue(value['taskClosureQualified']);self.assertEqual(len(value['tasks']),64)
        self.assertEqual(len(value['records']),126);self.assertEqual(value['rawSha256'],fork.sha(raw))

    def test_total_task_cap_refuses_root_and_64_children_without_pruning_raw(self):
        raw=b''.join(line(101,'fork() = '+str(pid)+' <0.000001>')+line(pid,'+++ exited with 0 +++') for pid in range(200,264))
        value=replay(raw);self.assertFalse(value['taskLineageQualified']);self.assertFalse(value['taskClosureQualified'])
        self.assertEqual(len(value['tasks']),64);self.assertEqual(len(value['records']),128);self.assertEqual(value['rawSha256'],fork.sha(raw))
        self.assertTrue(any(e['reason']=='total task cap including root' for e in value['errors']))

    def test_physical_caps_and_pending_newline_refuse(self):
        for raw,limits in ((trace(),Limits(records=3)),(trace(),Limits(bytes=10)),(trace(),Limits(record_bytes=16)),(trace()[:-1],Limits())):
            with self.subTest(limits=limits):
                value=replay(raw,limits=limits);self.assertFalse(value['parserComplete']);self.assertEqual(value['rawSha256'],fork.sha(raw))

    def test_exact_input_types(self):
        for arguments in (dict(raw='text',root_pid=101,root_epoch=EPOCH,run_id=RUN),dict(raw=b'',root_pid=True,root_epoch=EPOCH,run_id=RUN),dict(raw=b'',root_pid=101,root_epoch=EPOCH,run_id='bad')):
            with self.assertRaises(ValueError):fork.replay(**arguments)


if __name__=='__main__':unittest.main()
