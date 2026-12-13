"""Qualification adapter seams only; actual tracer evidence remains separate."""
import ast
import pathlib
import unittest

import notify_source_fork_probe as probe
import notify_source_capture as capture
import notify_source_fork as fork


class ForkProbeTests(unittest.TestCase):
    def test_selected_profile_fixture_is_opt_in_root_alias_with_actual_inode_and_whole_two_iovecs(self):
        text=pathlib.Path(probe.__file__).read_text();ast.parse(text)
        self.assertIn("os.fstat(left.fileno()).st_ino",text);self.assertIn("selectedLink=os.readlink",text)
        self.assertIn("left.sendmsg([frame[:8],frame[8:]])",text);self.assertIn("alias_socket.sendmsg([frame[:8],frame[8:]])",text)
        self.assertIn("selectedSocketLedgerQualified=False",text);self.assertIn("*report['profile']",text)
        self.assertIn("('selected',) if selected_socket_ledger else ('five','timeout','overflow')",text)

    def test_probe_uses_only_owned_fixture_and_no_supplied_attach_pid(self):
        text=pathlib.Path(probe.__file__).read_text();ast.parse(text)
        self.assertIn("'--fixture'",text);self.assertIn("out_dir=directory",text)
        self.assertIn("'-p',str(fixture_child.pid)",text);self.assertNotIn("add_argument('--pid'",text)
        self.assertIn("_epoch(fixture_child.pid)!=fixture_epoch",text)
        self.assertIn('SIGSTOP',text);self.assertIn('SIGCONT',text)
        self.assertNotIn('ssh',text);self.assertNotIn('kill-on-exit',text)
        self.assertIn("producer._verify_pins",text);self.assertIn('fixture-start.json',text)
        self.assertIn('derivedLostExit',text);self.assertIn('ownedGroupGone',text)

    def test_default_generated_program_is_exact_old_body_and_opt_in_changes_only_argv(self):
        args=['/tmp/bm-rig-transition-123-source-witness','101','9','a'*32,'7','123']
        program=capture.source_program('a'*32,args)
        code=capture.SUPERVISOR.split('// SOURCE ENTRY\n')[0];code=code[code.index(';')+1:]
        import json
        expected=(code+'\nfunction callbacks(nonce){source_main('+json.dumps(args,separators=(',',':'))+',true);};\n').encode()
        self.assertEqual(program,expected)
        original=capture.SUPERVISOR.splitlines();changed=capture.fork_supervisor().splitlines()
        differences=[(a,b) for a,b in zip(original,changed) if a!=b]
        self.assertEqual(len(differences),1);self.assertEqual(len(original),len(changed))
        self.assertIn("'-f','-q'",differences[0][1]);self.assertIn("'trace=all'",differences[0][1])
        self.assertIn('10000000000',capture.fork_supervisor())
        self.assertEqual(fork.MAX_TASKS,64);self.assertNotIn('--trace-fds',str(fork.PROFILE))

    def test_invalid_fork_profile_type_refuses(self):
        args=['/tmp/bm-rig-transition-123-source-witness','101','9','a'*32,'7','123']
        with self.assertRaises(ValueError):capture.source_program('a'*32,args,fork_diagnostic=1)


if __name__=='__main__':unittest.main()
