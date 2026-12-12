import hashlib
import json
import pathlib
import tempfile
import time
import unittest
from unittest.mock import patch

import peer_process
from peer_process import PeerProcessCapture


def process_stat(pid, start=100, ticks=0):
    fields = ['S', '1'] + ['0']*22
    fields[11] = str(ticks); fields[19] = str(start)
    return str(pid)+' (fixture peer) '+' '.join(fields)+'\n'


class PeerProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name).resolve()
        self.work = self.root/'bm-rig/work'; self.work.mkdir(parents=True)
        self.proc = self.root/'proc'; self.proc.mkdir()
        self.exe = self.work/'accel-ppp/build/accel-pppd/accel-pppd'
        self.exe.parent.mkdir(parents=True); self.exe.write_bytes(b'fixture executable')
        self.config = self.work/'accel-ppp.conf'; self.config.write_text('[pppoe]\ninterface=bmr-wan.101\n')
        self.pidfile = self.work/'accel-pppd.pid'; self.pidfile.write_text('777\n')
        self.base = self.proc/'777'; self.base.mkdir()
        self.argv = [str(self.exe), '-d', '-c', str(self.config), '-p', str(self.pidfile)]
        (self.base/'cmdline').write_bytes(b'\0'.join(a.encode() for a in self.argv)+b'\0')
        (self.base/'exe').symlink_to(self.exe)
        (self.base/'stat').write_text(process_stat(777))
        (self.base/'limits').write_text('Max open files 2147483584 2147483584 files\n')
        (self.base/'fd').mkdir()
        # A symlink to a deliberately missing target proves that FD targets are not opened.
        (self.base/'fd/1').symlink_to(self.root/'never-read-this-target')
        self.thread = self.base/'task/777'; self.thread.mkdir(parents=True)
        self.populate_thread(self.thread, 777)
        boot = self.proc/'sys/kernel/random'; boot.mkdir(parents=True)
        (boot/'boot_id').write_text('fixture-boot-id\n')
        (self.proc/'stat').write_text('cpu 10 0 0 100 0 0 0 0\ncpu0 10 0 0 100 0 0 0 0\n')
        (self.proc/'meminfo').write_text('MemTotal: 1024 kB\nMemAvailable: 512 kB\n')
        (self.proc/'net').mkdir()
        (self.proc/'net/softnet_stat').write_text(' '.join(['00000000']*13)+'\n')
        (self.proc/'pressure').mkdir()
        for resource in ['cpu','memory','io']:
            (self.proc/'pressure'/resource).write_text('some avg10=0.00 avg60=0.00 avg300=0.00 total=10\n')

    def populate_thread(self, directory, tid):
        for name,value in dict(stat=process_stat(tid), schedstat='100 20 2\n',
                               wchan='fixture_kernel_wait\n', stack='[<0>] fixture_kernel_wait\n').items():
            (directory/name).write_text(value)

    def capture(self, name='peer.jsonl', **kwargs):
        return PeerProcessCapture(self.root/name, self.work, proc=self.proc, **kwargs)

    def prepare(self, capture):
        pinned = capture.peer_identity(full=True)
        capture.expected = {k:v for k,v in pinned.items() if k not in ['exeSha256','configSha256']}
        capture.report['identity'] = pinned; capture.started = peer_process.now()

    def test_prepared_sample_uses_collector_clock_when_clock_origins_differ(self):
        capture = self.capture()
        with patch('peer_process.now', side_effect=[10.0, 10.25, 10.26]), \
                patch('time.perf_counter', return_value=1000000.0):
            self.prepare(capture)
            row = capture.sample()
        self.assertEqual(row['elapsedSeconds'], .25)
        self.assertAlmostEqual(row['observerMs'], 10.0)
        self.assertFalse(row['errors'])

    def wait_sample(self, capture):
        for _ in range(100):
            if capture.report['samples'] or capture.report['errors']: return
            capture.stop.wait(.01)
        self.fail('local fixture observer did not sample')

    def test_real_thread_success_closes_and_hashes_private_artifact(self):
        capture = self.capture().start(); self.addCleanup(capture.finish)
        self.wait_sample(capture)
        report = capture.finish()
        self.assertTrue(report['complete'], report)
        self.assertTrue(capture.stream.closed); self.assertFalse(capture.thread.is_alive())
        body = capture.output.read_bytes(); row = json.loads(body)
        self.assertEqual(report['artifact']['sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(report['bytes'], len(body)); self.assertEqual(row['fdCount'], 1)
        self.assertNotIn('netdev', row); self.assertNotIn('never-read-this-target', body.decode())
        self.assertEqual(row['threads'][0]['wchan'], 'fixture_kernel_wait\n')
        self.assertEqual(row['threads'][0]['schedstat'], '100 20 2\n')
        self.assertIs(capture.finish(), report)

    def test_wrong_root_command_executable_and_listener_rejected(self):
        with self.assertRaisesRegex(ValueError, 'isolated bm-rig'):
            PeerProcessCapture(self.root/'out', self.root/'unrelated/work', proc=self.proc)
        for change in ['command','executable','listener']:
            capture = self.capture(change+'.jsonl')
            if change == 'command':
                (self.base/'cmdline').write_bytes(b'/unrelated/accel-pppd\0')
            elif change == 'executable':
                (self.base/'cmdline').write_bytes(b'\0'.join(a.encode() for a in self.argv)+b'\0')
                (self.base/'exe').unlink(); (self.base/'exe').symlink_to(self.config)
            else:
                (self.base/'exe').unlink(); (self.base/'exe').symlink_to(self.exe)
                self.config.write_text('interface=eth0\n')
            with self.assertRaises(ValueError): capture.start()
            self.assertFalse(capture.finish()['complete']); self.assertFalse(capture.output.exists())

    def test_redirected_work_or_config_rejected(self):
        alias = self.root/'alias'; alias.symlink_to(self.work.parent, target_is_directory=True)
        with self.assertRaises(ValueError): PeerProcessCapture(self.root/'out', alias/'work', proc=self.proc)
        original = self.work/'original.conf'; self.config.rename(original); self.config.symlink_to(original)
        with self.assertRaises(ValueError): self.capture()

    def test_missing_stack_is_retained_and_incomplete(self):
        (self.thread/'stack').unlink()
        capture = self.capture()
        with self.assertRaisesRegex(ValueError, 'initial peer proc sample incomplete'): capture.start()
        report = capture.finish(); row = json.loads(capture.output.read_text())
        self.assertFalse(report['complete']); self.assertIsNone(row['threads'][0]['stack'])
        self.assertTrue(any('stack' in error for error in row['errors']))
        self.assertTrue(report['artifact']['sha256'])

    def test_identity_changes_stop_capture(self):
        for name in ['stat', 'boot', 'pidfile', 'config', 'exe']:
            with self.subTest(name=name):
                capture = self.capture(name+'.jsonl'); self.prepare(capture)
                path = {'stat':self.base/'stat', 'boot':self.proc/'sys/kernel/random/boot_id',
                        'pidfile':self.pidfile, 'config':self.config, 'exe':self.exe}[name]
                original = path.read_bytes()
                path.write_bytes(process_stat(777, start=200).encode() if name == 'stat' else original+b'changed')
                with self.assertRaises((ValueError, FileNotFoundError)): capture.sample()
                path.write_bytes(original)

    def test_thread_budget_never_silently_truncates(self):
        capture = self.capture(); self.prepare(capture)
        with patch('peer_process.MAX_THREADS', 0), self.assertRaisesRegex(ValueError, 'thread count'):
            capture.sample()

    def test_gap_and_thread_counter_reset_are_retained(self):
        capture = self.capture(); self.prepare(capture)
        capture.sample()
        capture.previous['at'] -= 3
        (self.thread/'schedstat').write_text('1 1 1\n')
        row = capture.sample()
        self.assertEqual(capture.report['gaps'], 1)
        self.assertTrue(any('gap' in error for error in row['errors']))
        self.assertTrue(any('reset' in error for error in row['errors']))

    def test_host_counter_reset_is_retained(self):
        capture = self.capture(); self.prepare(capture); capture.sample()
        (self.proc/'stat').write_text('cpu 1 0 0 1 0 0 0 0\ncpu0 1 0 0 1 0 0 0 0\n')
        self.assertTrue(any('CPU counters reset' in error for error in capture.sample()['errors']))

    def test_thread_disappearance_is_not_silently_ignored(self):
        capture = self.capture(); self.prepare(capture)
        original = pathlib.Path.open
        def vanished(path, *args, **kwargs):
            if path == self.thread/'wchan': raise ProcessLookupError('fixture thread vanished')
            return original(path, *args, **kwargs)
        with patch.object(pathlib.Path, 'open', vanished): row = capture.sample()
        self.assertTrue(any('vanished' in error for error in row['errors']))

    def test_byte_and_time_limits_cannot_complete(self):
        for kind in ['byte','time']:
            capture = self.capture(kind+'.jsonl')
            with patch('peer_process.MAX_BYTES', 1 if kind == 'byte' else 32*1024**2):
                if kind == 'time':
                    original = capture.sample
                    def expired():
                        row = original(); capture.started -= 1801; return row
                    context = patch.object(capture, 'sample', expired)
                else: context = patch.object(capture, 'seconds', 1800)
                with context:
                    if kind == 'byte':
                        with self.assertRaisesRegex(ValueError, 'byte limit'): capture.start()
                    else:
                        capture.start(); self.addCleanup(capture.finish); capture.thread.join(2)
                    report = capture.finish()
            self.assertFalse(report['complete'])
            self.assertEqual(report['endReason'], 'start-error' if kind == 'byte' else 'time-limit')
            self.assertTrue(capture.thread is None or not capture.thread.is_alive()); self.assertTrue(capture.stream.closed)

    def test_partial_start_preserves_error_and_closes_stream(self):
        capture = self.capture()
        sentinel = RuntimeError('fixture thread start failure')
        with patch('peer_process.threading.Thread.start', side_effect=sentinel):
            with self.assertRaises(RuntimeError) as raised: capture.start()
        self.assertIs(raised.exception, sentinel)
        self.assertTrue(capture.stream.closed); self.assertFalse(capture.finish()['complete'])
        self.assertEqual(capture.report['endReason'], 'start-error')

    def test_periodic_byte_cap_retains_initial_record(self):
        capture = self.capture()
        # A small patched ceiling exercises the subsequent write, without a huge fixture.
        with patch('peer_process.INTERVAL', .05):
            capture.start(); self.addCleanup(capture.finish)
            with patch('peer_process.MAX_BYTES', capture.report['bytes']+1):
                capture.thread.join(2); report = capture.finish()
        self.assertFalse(report['complete']); self.assertEqual(report['endReason'], 'byte-limit')
        self.assertEqual(report['samples'], 1); self.assertEqual(len(capture.output.read_text().splitlines()), 1)

    def test_periodic_identity_loss_stops_without_touching_peer(self):
        capture = self.capture()
        with patch('peer_process.INTERVAL', .01):
            capture.start(); self.addCleanup(capture.finish)
            (self.base/'cmdline').write_bytes(b'foreign\0')
            capture.thread.join(2); report = capture.finish()
        self.assertFalse(report['complete']); self.assertEqual(report['endReason'], 'read-error')
        self.assertEqual(report['samples'], 1); self.assertTrue(report['artifact'])
        self.assertEqual((self.base/'cmdline').read_bytes(), b'foreign\0')

    def test_start_error_survives_additional_close_interrupt(self):
        capture = self.capture(); original_error = RuntimeError('original startup error')
        import os
        original_fdopen = os.fdopen
        class InterruptedClose:
            def __init__(self, stream): self.stream = stream
            def __getattr__(self, name): return getattr(self.stream, name)
            def close(self):
                self.stream.close(); raise KeyboardInterrupt('cleanup interrupt')
        with patch('peer_process.os.fdopen', side_effect=lambda fd,mode: InterruptedClose(original_fdopen(fd,mode))), \
                patch('peer_process.threading.Thread.start', side_effect=original_error):
            with self.assertRaises(RuntimeError) as raised: capture.start()
        self.assertIs(raised.exception, original_error); self.assertTrue(capture.stream.closed)
        self.assertTrue(any('cleanup interrupt' in error for error in capture.report['errors']))
        self.assertFalse(capture.finish()['complete'])

    def test_final_clock_failure_cannot_complete(self):
        capture = self.capture().start(); capture.stop.set(); capture.thread.join(2)
        with patch('peer_process.now', return_value=float('nan')): report = capture.finish()
        self.assertFalse(report['complete']); self.assertIsNone(report['elapsedSeconds'])

    def test_start_error_survives_finish_clock_failure_and_retains_artifact(self):
        from peer_process import now
        for cleanup_type in [OSError, KeyboardInterrupt]:
            with self.subTest(cleanup_type=cleanup_type):
                capture = self.capture(cleanup_type.__name__+'-clock.jsonl')
                original = RuntimeError('original thread startup exception')
                with patch('peer_process.now', wraps=now) as elapsed_clock:
                    def start_failure():
                        elapsed_clock.side_effect = cleanup_type('finish clock failed')
                        raise original
                    with patch('peer_process.threading.Thread.start', side_effect=start_failure):
                        with self.assertRaises(RuntimeError) as raised: capture.start()
                self.assertIs(raised.exception, original)
                self.assertTrue(capture.stream.closed); self.assertTrue(capture.finished)
                report = capture.finish()
                self.assertFalse(report['complete']); self.assertEqual(report['endReason'], 'start-error')
                self.assertIsNone(report['elapsedSeconds'])
                self.assertTrue(any('finish clock failed' in error for error in report['errors']))
                self.assertEqual(report['artifact']['sha256'], hashlib.sha256(capture.output.read_bytes()).hexdigest())
                self.assertEqual(len(capture.output.read_text().splitlines()), 1)

    def test_start_error_survives_finish_thread_state_failure(self):
        for cleanup_type in [OSError, KeyboardInterrupt]:
            with self.subTest(cleanup_type=cleanup_type):
                capture = self.capture(cleanup_type.__name__+'-thread.jsonl')
                original = RuntimeError('original thread startup exception')
                with patch('peer_process.threading.Thread.start', side_effect=original), \
                        patch('peer_process.threading.Thread.is_alive', side_effect=cleanup_type('thread state unread')):
                    with self.assertRaises(RuntimeError) as raised: capture.start()
                self.assertIs(raised.exception, original); self.assertTrue(capture.stream.closed)
                report = capture.finish()
                self.assertFalse(report['complete']); self.assertFalse(report['stopped'])
                self.assertTrue(any('thread state unread' in error for error in report['errors']))
                self.assertTrue(report['artifact']['sha256'])

    def test_finish_wall_clock_failure_retains_artifact(self):
        capture = self.capture().start(); capture.stop.set(); capture.thread.join(2)
        with patch('peer_process.time.time_ns', side_effect=KeyboardInterrupt('wall clock failed')):
            report = capture.finish()
        self.assertTrue(capture.stream.closed); self.assertFalse(report['complete'])
        self.assertIsNone(report['finishedAtNs']); self.assertTrue(report['artifact']['sha256'])

    def test_existing_artifact_is_never_overwritten(self):
        capture = self.capture(); capture.output.write_bytes(b'preserved')
        with self.assertRaises(FileExistsError): capture.start()
        self.assertEqual(capture.output.read_bytes(), b'preserved')

    def test_final_hash_identity_and_artifact_tamper_cannot_complete(self):
        for kind in ['config','artifact']:
            capture = self.capture(kind+'.jsonl').start(); self.addCleanup(capture.finish); self.wait_sample(capture)
            capture.stop.set(); capture.thread.join(2)
            path = self.config if kind == 'config' else capture.output
            with path.open('ab') as stream: stream.write(b'changed')
            self.assertFalse(capture.finish()['complete'])
            if kind == 'config':
                self.assertFalse(capture.report['identityUnchanged']); self.config.write_text('[pppoe]\ninterface=bmr-wan.101\n')

    def test_finish_close_failure_is_retained(self):
        capture = self.capture().start(); self.addCleanup(capture.finish); self.wait_sample(capture)
        stream = capture.stream
        class BadClose:
            def close(self):
                stream.close(); raise OSError('fixture close error')
        capture.stop.set(); capture.thread.join(2); capture.stream = BadClose()
        report = capture.finish()
        self.assertFalse(report['complete']); self.assertTrue(stream.closed)
        self.assertTrue(any('fixture close error' in error for error in report['errors']))

    def test_duration_bound_and_missing_pid(self):
        for seconds in [0,1801,True]:
            with self.assertRaises(ValueError): self.capture(seconds=seconds)
        self.pidfile.unlink()
        with self.assertRaises(FileNotFoundError): self.capture().start()


if __name__ == '__main__': unittest.main()
