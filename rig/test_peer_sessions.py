import base64
import hashlib
import json
import os
import subprocess
import sys
import unittest
import zlib
from unittest.mock import patch

import peer_sessions
import test_peer_process
from peer_sessions import PeerSessionCapture, decode_session_table, session_table
from peer_state import parse_sessions


RAW = (b'ifname | username | calling-sid | ip | type | state | uptime | extra\n'
       b'-------+----------+-------------+----+------+-------+--------+------\n'
       b'ppp1 | rig | 02:82:45:0a:00:65 | 10.64.1.1 | pppoe | active | 00:02:10 | old\n'
       b'ppp2 | rig | 02:82:45:0a:00:65 | 10.64.2.1 | pppoe | active | 00:00:20 | new\n')


class PeerSessionTests(unittest.TestCase):
    populate_thread = test_peer_process.PeerProcessTests.populate_thread

    def setUp(self):
        test_peer_process.PeerProcessTests.setUp(self)
        self.cli = self.work/'accel-ppp/build/accel-cmd/accel-cmd'
        self.cli.parent.mkdir(parents=True); self.cli.write_bytes(b'fixture CLI executable')
        for root in [self.base, self.proc/'self', self.proc/'thread-self']:
            (root/'ns').mkdir(parents=True)
            (root/'ns/net').symlink_to('net:[123]')
        (self.base/'net').mkdir()
        (self.base/'net/tcp').write_text('sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n'
            '0: 0100007F:07D1 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9876 1\n')
        (self.base/'fd/3').symlink_to('socket:[9876]')

    def capture(self, name='sessions.jsonl', **kwargs):
        return PeerSessionCapture(self.root/name, self.work, proc=self.proc, **kwargs)

    def good_result(self, **kwargs):
        return dict(exit=0, timedOut=False, outputLimit=False, stdout=RAW, stderr=b'') | kwargs

    def prepare(self, capture):
        pinned = capture.identity(full=True)
        capture.expected = {k:v for k,v in pinned.items() if k not in ['exeSha256','configSha256','cliSha256']}
        capture.report['identity'] = pinned; capture.started = peer_sessions.now()

    def test_baseline_pins_cli_listener_and_retains_both_cohorts_losslessly(self):
        capture = self.capture()
        with patch.object(capture, 'read_cli', return_value=self.good_result()):
            capture.start(); report = capture.finish()
        self.assertTrue(report['complete'], report)
        self.assertFalse(report['acceptance']); self.assertTrue(report['diagnosticOnly'])
        self.assertEqual(report['identity']['listener']['inode'], '9876')
        self.assertEqual(report['identity']['cliSha256'], hashlib.sha256(self.cli.read_bytes()).hexdigest())
        self.assertEqual(report['identity'], report['finalIdentity']); self.assertTrue(report['sourceUnchanged'])
        self.assertEqual(report['tableEncoding'], 'zlib-base64-json-rows')
        row = json.loads(capture.output.read_text())
        self.assertEqual(decode_session_table(row['sessions']), parse_sessions(RAW.decode()))
        self.assertEqual(row['cli']['stdoutSha256'], hashlib.sha256(RAW).hexdigest())
        self.assertTrue(row['read']); self.assertTrue(row['identityVerified'])
        self.assertEqual(row['phase'], 'baseline')
        self.assertEqual(report['artifact']['sha256'], hashlib.sha256(capture.output.read_bytes()).hexdigest())
        self.assertIs(capture.finish(), report)

    def test_empty_table_and_transition_cells_are_preserved(self):
        empty = RAW.splitlines()[0]+b'\n'+RAW.splitlines()[1]+b'\n'
        self.assertEqual(decode_session_table(session_table(empty)), [])
        transition = empty+b' | rig | 02:82:45:0a:00:65 |  | pppoe | starting | 00:00:00 | \n'
        self.assertEqual(decode_session_table(session_table(transition)), parse_sessions(transition.decode()))

    def test_leader_namespace_change_does_not_reject_reader_in_peer_namespace(self):
        capture = self.capture(); self.prepare(capture)
        leader = self.proc/'self/ns/net'
        leader.unlink(); leader.symlink_to('net:[999]')
        with patch.object(capture, 'read_cli', return_value=self.good_result()) as reader:
            row = capture.sample()
        reader.assert_called_once()
        self.assertTrue(row['read']); self.assertTrue(row['identityVerified']); self.assertEqual(row['errors'], [])
        self.assertEqual(capture.identity(full=True), capture.report['identity'])

    def test_reader_namespace_change_rejects_even_when_leader_still_matches_peer(self):
        capture = self.capture(); self.prepare(capture)
        reader_ns = self.proc/'thread-self/ns/net'
        reader_ns.unlink(); reader_ns.symlink_to('net:[999]')
        with patch.object(capture, 'read_cli') as reader: row = capture.sample()
        reader.assert_not_called()
        self.assertFalse(row['read']); self.assertFalse(row['identityVerified'])
        self.assertTrue(any('another network namespace' in error for error in row['errors']))

    @unittest.skipUnless(os.environ.get('BM_PEER_SESSION_NETNS_TEST') == '1',
                         'isolated Linux network namespace probe is opt-in')
    def test_real_worker_listener_and_cli_child_use_worker_namespace(self):
        # All namespace changes and the loopback listener are inside a separate
        # bounded process; the test runner and existing host services stay put.
        probe = r'''
import json, os, subprocess, sys, threading
from peer_sessions import PeerSessionCapture
os.unshare(os.CLONE_NEWNET)
peer = subprocess.Popen([sys.executable, '-c',
    'import select,socket,sys; s=socket.socket(); s.bind(("127.0.0.1",2001)); s.listen(); '
    'print("ready",flush=True); select.select([sys.stdin],[],[],12)'],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    assert peer.stdout.readline() == b'ready\n', peer.stderr.read()
    peer_ns = os.readlink('/proc/'+str(peer.pid)+'/ns/net')
    release = threading.Event(); ready = threading.Event(); rows = []; errors = []
    def worker():
        try:
            ready.set()
            assert release.wait(3), 'leader did not enter its private namespace'
            capture = PeerSessionCapture('/unused-evidence', sys.argv[1])
            listener = capture.listener_identity(peer.pid)
            reader_ns = os.readlink('/proc/thread-self/ns/net')
            leader_ns = os.readlink('/proc/self/ns/net')
            assert reader_ns == peer_ns and leader_ns != reader_ns
            capture.argv = [sys.executable, '-c',
                'import os; print(os.readlink("/proc/thread-self/ns/net"))']
            cli = capture.read_cli()
            assert cli['exit'] == 0 and not cli['stderr'] and not cli['timedOut'] and not cli['outputLimit'], cli
            assert capture.child is None, 'owned namespace probe child was not reaped'
            child_ns = cli['stdout'].decode().strip()
            assert child_ns == reader_ns, 'CLI child did not inherit worker namespace'
            os.unshare(os.CLONE_NEWNET)
            try: capture.listener_identity(peer.pid)
            except ValueError as error: assert 'another network namespace' in str(error)
            else: raise AssertionError('true reader namespace mismatch accepted')
            rows.append(dict(peer=peer_ns, worker=reader_ns, leader=leader_ns,
                             child=child_ns, listener=listener, wrongWorkerRejected=True))
        except BaseException as error: errors.append(repr(error))
    thread = threading.Thread(target=worker, daemon=True); thread.start()
    assert ready.wait(3), 'worker did not start'
    os.unshare(os.CLONE_NEWNET); release.set(); thread.join(timeout=8)
    assert not thread.is_alive() and not errors and len(rows) == 1, errors
    print(json.dumps(rows[0]))
finally:
    peer.stdin.close()
    try: peer.wait(timeout=2)
    except subprocess.TimeoutExpired: peer.kill(); peer.wait(timeout=2)
    peer.stdout.close(); peer.stderr.close()
'''
        result = subprocess.run([sys.executable, '-c', probe, str(self.work)], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        observed = json.loads(result.stdout)
        self.assertEqual(observed['peer'], observed['worker'])
        self.assertEqual(observed['child'], observed['worker'])
        self.assertNotEqual(observed['leader'], observed['worker'])
        self.assertTrue(observed['wrongWorkerRejected'])
        print('isolated peer session namespace probe: '+json.dumps(observed, sort_keys=True), flush=True)

    def test_decoder_rejects_metadata_hash_count_columns_and_malformed_data(self):
        mutations = [dict(decodedBytes=1), dict(decodedSha256='0'*64), dict(rows=1),
                     dict(data='!not base64'), dict(encoding='unknown'), dict(rows=True),
                     dict(decodedBytes=peer_sessions.MAX_TABLE_BYTES+1), dict(data=base64.b64encode(b'bad zlib').decode()),
                     dict(columns=['ifname']*7), dict(columns=['ifname','username','calling-sid','ip','type','state','bad field'])]
        for change in mutations:
            with self.subTest(change=change):
                table = {**session_table(RAW), **change}
                with self.assertRaises(ValueError): decode_session_table(table)
        table = session_table(RAW)
        table['data'] = base64.b64encode(base64.b64decode(table['data'])+b'trailing').decode()
        with self.assertRaises(ValueError): decode_session_table(table)

    def test_decoder_bounds_decompression_before_json_allocation_and_checks_cells(self):
        table = session_table(RAW)
        table['data'] = base64.b64encode(zlib.compress(b'x'*(peer_sessions.MAX_TABLE_BYTES+1))).decode()
        with self.assertRaisesRegex(ValueError, 'over-limit'): decode_session_table(table)
        for rows in [[[None]*len(table['columns'])], [['x']]]:
            body = json.dumps(rows).encode()
            invalid = {**session_table(RAW), 'rows':1, 'decodedBytes':len(body),
                'decodedSha256':hashlib.sha256(body).hexdigest(), 'data':base64.b64encode(zlib.compress(body)).decode()}
            with self.assertRaisesRegex(ValueError, 'rows/count/cells'): decode_session_table(invalid)

    def test_row_and_column_limits_never_silently_truncate(self):
        with patch('peer_sessions.MAX_ROWS', 1), self.assertRaisesRegex(ValueError, 'rows exceed'): session_table(RAW)
        duplicate = RAW.replace(b' | extra', b' | uptime')
        with self.assertRaises(ValueError): session_table(duplicate)
        huge = RAW.replace(b' | old', b' | '+b'x'*513)
        with self.assertRaisesRegex(ValueError, 'cell exceeds'): session_table(huge)

    def test_redirected_cli_and_unowned_wrong_endpoint_or_namespace_refuse_start(self):
        for kind in ['cli','owner','port','namespace','ambiguous']:
            with self.subTest(kind=kind):
                capture = self.capture(kind+'.jsonl')
                tcp = self.base/'net/tcp'; original = tcp.read_bytes()
                if kind == 'cli':
                    self.cli.unlink(); self.cli.symlink_to(self.exe)
                elif kind == 'owner':
                    (self.base/'fd/3').unlink(); (self.base/'fd/3').symlink_to('socket:[9999]')
                elif kind == 'port': tcp.write_bytes(original.replace(b'07D1', b'07D2'))
                elif kind == 'namespace':
                    (self.base/'ns/net').unlink(); (self.base/'ns/net').symlink_to('net:[999]')
                else: tcp.write_bytes(original+original.splitlines()[1]+b'\n')
                with patch('peer_sessions.subprocess.Popen') as spawn, self.assertRaises(ValueError): capture.start()
                spawn.assert_not_called(); self.assertFalse(capture.finish()['complete'])
                self.assertFalse(capture.output.exists())
                if kind == 'cli': self.cli.unlink(); self.cli.write_bytes(b'fixture CLI executable')
                (self.base/'fd/3').unlink(); (self.base/'fd/3').symlink_to('socket:[9876]')
                (self.base/'ns/net').unlink(); (self.base/'ns/net').symlink_to('net:[123]')
                tcp.write_bytes(original)

    def test_identity_change_after_cli_read_is_retained_and_never_trusted(self):
        capture = self.capture(); self.prepare(capture)
        def changed():
            self.cli.write_bytes(b'changed CLI'); return self.good_result()
        with patch.object(capture, 'read_cli', side_effect=changed): row = capture.sample()
        self.assertFalse(row['read']); self.assertFalse(row['identityVerified'])
        self.assertEqual(decode_session_table(row['sessions']), parse_sessions(RAW.decode()))
        self.assertTrue(any('identity changed' in error for error in row['errors']))

    def test_proc_start_boot_config_and_listener_changes_are_rejected_before_command(self):
        for kind in ['start','boot','config','listener']:
            with self.subTest(kind=kind):
                capture = self.capture(); self.prepare(capture)
                path = {'start':self.base/'stat', 'boot':self.proc/'sys/kernel/random/boot_id',
                        'config':self.config, 'listener':self.base/'net/tcp'}[kind]
                original = path.read_bytes()
                path.write_bytes(test_peer_process.process_stat(777, start=200).encode() if kind == 'start' else original+b'changed')
                with patch.object(capture, 'read_cli') as reader: row = capture.sample()
                reader.assert_not_called(); self.assertFalse(row['read']); self.assertTrue(row['errors'])
                path.write_bytes(original)

    def test_cli_exit_stderr_timeout_and_parse_failure_retain_raw_error_evidence(self):
        for change in [dict(exit=1), dict(stderr=b'warning'), dict(timedOut=True),
                       dict(outputLimit=True), dict(stdout=b'bad table'), dict(readError='fixture read failed')]:
            with self.subTest(change=change):
                capture = self.capture(); self.prepare(capture)
                result = {**self.good_result(), **change}
                with patch.object(capture, 'read_cli', return_value=result): row = capture.sample()
                self.assertFalse(row['read']); self.assertTrue(row['identityVerified']); self.assertTrue(row['errors'])
                self.assertEqual(base64.b64decode(row['cli']['stdoutBase64']), result['stdout'])
                self.assertEqual(base64.b64decode(row['cli']['stderrBase64']), result['stderr'])

    def test_gaps_capture_bytes_and_expiry_are_incomplete(self):
        capture = self.capture(); self.prepare(capture); capture.previous = capture.started-7
        with patch.object(capture, 'read_cli', return_value=self.good_result()): row = capture.sample()
        self.assertEqual(capture.report['gaps'], 1); self.assertTrue(row['errors'])
        bounded = self.capture('bounded.jsonl')
        with patch('peer_sessions.MAX_BYTES', 1), patch.object(bounded, 'read_cli', return_value=self.good_result()) as read:
            with self.assertRaises(ValueError): bounded.start()
            report = bounded.finish()
        read.assert_not_called()
        self.assertFalse(report['complete']); self.assertEqual(report['samples'], 0)
        self.assertTrue(any('reserve exhausted before' in error for error in report['errors']))
        self.assertEqual(bounded.output.stat().st_size, 0)
        expired = self.capture('expired.jsonl')
        with patch.object(expired, 'read_cli', return_value=self.good_result()):
            expired.start(); expired.started -= 1801; report = expired.finish()
        self.assertFalse(report['complete']); self.assertTrue(any('time limit' in error for error in report['errors']))

    def spawn_fixture(self, body, children):
        original = subprocess.Popen
        def spawn(argv, **kwargs):
            self.assertEqual(argv, [str(self.cli), '-4', '-n', '-H', '127.0.0.1', '-p', '2001',
                                    '-t', '1500ms', 'show', 'sessions'])
            self.assertNotIn('preexec_fn', kwargs); self.assertNotIn('shell', kwargs)
            child = original([sys.executable, '-c', body], **kwargs); children.append(child)
            return child
        return spawn

    def test_real_pipe_read_has_output_bounds_and_reaps_only_owned_cli_child(self):
        for name, body, change, flag in [
            ('stdout', 'import sys; sys.stdout.buffer.write(b"x"*1000000)', dict(MAX_STDOUT=16), 'outputLimit'),
            ('stderr', 'import sys; sys.stderr.buffer.write(b"x"*1000000)', dict(MAX_STDERR=16), 'outputLimit'),
            ('timeout', 'import time; time.sleep(10)', dict(READ_TIMEOUT=.03), 'timedOut')]:
            with self.subTest(name=name):
                capture, children = self.capture(name+'.jsonl'), []
                with patch.multiple(peer_sessions, **change), patch('peer_sessions.subprocess.Popen', self.spawn_fixture(body, children)):
                    result = capture.read_cli()
                self.assertTrue(result[flag]); self.assertIsNone(capture.child)
                self.assertTrue(all(child.poll() is not None for child in children))
                self.assertLessEqual(len(result['stdout']), change.get('MAX_STDOUT', peer_sessions.MAX_STDOUT))
                self.assertLessEqual(len(result['stderr']), change.get('MAX_STDERR', peer_sessions.MAX_STDERR))

    def test_startup_timeout_reaps_child_and_preserves_failed_artifact(self):
        capture, children = self.capture(), []
        with patch('peer_sessions.READ_TIMEOUT', .03), \
                patch('peer_sessions.subprocess.Popen', self.spawn_fixture('import time; time.sleep(10)', children)):
            with self.assertRaisesRegex(ValueError, 'initial peer sessions sample incomplete'): capture.start()
        report = capture.finish()
        self.assertFalse(report['complete']); self.assertTrue(report['stopped']); self.assertIsNone(capture.child)
        self.assertTrue(all(child.poll() is not None for child in children))
        self.assertTrue(json.loads(capture.output.read_text())['cli']['timedOut'])

    def test_failed_wait_or_kill_retains_owned_handle_for_finish_retry(self):
        for kind in ['wait', 'kill']:
            with self.subTest(kind=kind):
                capture, children = self.capture(kind+'.jsonl'), []
                spawn = self.spawn_fixture('import time; time.sleep(10)', children)
                def injected(argv, **kwargs):
                    child = spawn(argv, **kwargs)
                    original_wait, original_kill = child.wait, child.kill
                    calls = []
                    def wait(timeout=None):
                        calls.append('wait')
                        if calls.count('wait') == 1: raise subprocess.TimeoutExpired(argv, timeout)
                        return original_wait(timeout=timeout)
                    def kill():
                        calls.append('kill')
                        if kind == 'kill' and calls.count('kill') == 1: raise OSError('fixture kill failed')
                        return original_kill()
                    child.wait, child.kill = wait, kill
                    return child
                with patch('peer_sessions.READ_TIMEOUT', .03), patch('peer_sessions.subprocess.Popen', injected):
                    result = capture.read_cli()
                    self.assertTrue(result['childCleanupPending']); self.assertIs(capture.child, children[0])
                    self.assertEqual(capture.report['pendingChildPid'], children[0].pid)
                    report = capture.finish()
                self.assertFalse(report['complete']); self.assertTrue(report['ownedChildCleaned'])
                self.assertIsNone(capture.child); self.assertNotIn('pendingChildPid', report)
                self.assertTrue(all(child.poll() is not None for child in children))
                self.assertIn('cleanupError', result)

    def test_delayed_worker_has_no_final_hash_and_finish_is_retryable(self):
        capture = self.capture()
        with patch.object(capture, 'read_cli', return_value=self.good_result()): capture.start()
        capture.stop.set(); capture.thread.join(timeout=1)
        class DelayedThread:
            alive = True
            def join(self, timeout): pass
            def is_alive(self): return self.alive
        capture.thread = DelayedThread()
        report = capture.finish()
        self.assertFalse(report['stopped']); self.assertFalse(capture.finished)
        self.assertFalse(capture.stream.closed); self.assertNotIn('artifact', report)
        capture.thread.alive = False
        report = capture.finish()
        self.assertTrue(report['stopped']); self.assertTrue(capture.finished); self.assertTrue(capture.stream.closed)
        self.assertIn('artifact', report); self.assertFalse(report['complete'])

    def test_background_cli_error_is_retained_without_ending_recovery_observation(self):
        capture = self.capture(); calls = []
        def read():
            calls.append(1)
            if len(calls) == 2: return {**self.good_result(), 'exit':1}
            if len(calls) == 3: capture.stop.set()
            return self.good_result()
        with patch('peer_sessions.INTERVAL', .01), patch.object(capture, 'read_cli', side_effect=read):
            capture.start(); capture.thread.join(timeout=1); report = capture.finish()
        self.assertEqual(report['samples'], 3); self.assertFalse(report['complete'])
        rows = [json.loads(line) for line in capture.output.read_text().splitlines()]
        self.assertEqual([row['phase'] for row in rows], ['baseline','background','background'])
        self.assertFalse(rows[1]['read']); self.assertTrue(rows[2]['read'])

    def test_changed_artifact_can_never_complete(self):
        capture = self.capture()
        with patch.object(capture, 'read_cli', return_value=self.good_result()):
            capture.start()
            with capture.output.open('ab') as stream: stream.write(b'changed')
            report = capture.finish()
        self.assertFalse(report['complete']); self.assertTrue(any('artifact identity/bytes' in error for error in report['errors']))


if __name__ == '__main__': unittest.main()
