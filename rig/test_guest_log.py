import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import guest_log


class BindingViewTests(unittest.TestCase):
    def collect(self, directory, *, unread=False, total=501, empty_stats=False):
        calls = []
        def call(label, obj, method, args=None):
            calls.append((obj, method, args))
            if method == 'info':
                return dict(read=True, complete=True, instances=[dict(ready=True, free=432)])
            if method == 'stats':
                return {} if empty_stats else dict(passTotals={}, netifd={})
            start = args['offset']
            return dict(read=not (unread and start == 500), offset=start, limit=500,
                        total=total, filteredCount=total,
                        wans=[dict(name='wan'+str(i), state='warning') for i in range(start, min(start+500, total))])
        return guest_log.binding_view(SimpleNamespace(out=pathlib.Path(directory), call=call), 'binding'), calls

    def test_reads_past_500_without_turning_warning_or_free_count_into_readiness(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.collect(directory)
            saved = json.loads((pathlib.Path(directory)/result['file']).read_text())
            self.assertTrue(result['complete'])
            self.assertFalse(result['acceptance'])
            self.assertEqual([args['offset'] for _, method, args in calls if method == 'wans'], [0, 500])
            self.assertEqual(sum(len(page['wans']) for page in saved['pages']), 501)
            self.assertEqual(saved['info']['instances'][0]['free'], 432)
            self.assertEqual(saved['pages'][1]['wans'][0]['state'], 'warning')
            self.assertTrue(all(obj == 'bm.wanbind' and method in ['info', 'stats', 'wans'] for obj, method, _ in calls))

    def test_unread_page_and_collection_cap_are_incomplete(self):
        for options in [dict(unread=True), dict(total=6001), dict(empty_stats=True)]:
            with self.subTest(options=options), tempfile.TemporaryDirectory() as directory:
                result, calls = self.collect(directory, **options)
                self.assertFalse(result['complete'])
                self.assertTrue(result['problems'])
                self.assertLessEqual(len(calls), 14)


@unittest.skipUnless(sys.platform == 'linux', 'POSIX subprocess file limits')
class GuestLogTests(unittest.TestCase):
    @staticmethod
    def vm(reader):
        return SimpleNamespace(run=lambda label, command, **kwargs:
                               SimpleNamespace(stdout=reader(label, command), stderr=b'', returncode=0))

    def launch(self, directory, body):
        return guest_log.GuestLog([sys.executable, '-u', '-c', body], directory, 'boot')

    def wait_output(self, capture):
        until = time.monotonic()+5
        while capture.stdout.stat().st_size == 0 and capture.child.poll() is None:
            if time.monotonic() > until:
                self.fail('child produced no output')
            time.sleep(.01)

    def test_live_history_is_retained_and_only_owned_child_is_stopped(self):
        with tempfile.TemporaryDirectory() as directory:
            log = self.launch(directory, 'import time;print("history");print("live");time.sleep(60)')
            try:
                self.wait_output(log)
                result = log.finish()
                self.assertTrue(result['complete'])
                self.assertFalse(result['acceptance'])
                self.assertFalse(result['exitedBeforeStop'])
                self.assertIsNotNone(log.child.poll())
                self.assertEqual(log.stdout.read_text(), 'history\nlive\n')
                self.assertEqual(log.finish(), result)
                with self.assertRaises(FileExistsError):
                    self.launch(directory, 'print("overwrite")')
                self.assertEqual(log.stdout.read_text(), 'history\nlive\n')
            finally:
                log.finish()

    def test_early_exit_and_stderr_never_report_complete(self):
        for body in ['print("history only")', 'import sys;print("read failed",file=sys.stderr);sys.exit(1)']:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as directory:
                log = self.launch(directory, body)
                log.child.wait(timeout=5)
                result = log.finish()
                self.assertFalse(result['complete'])
                self.assertTrue(result['exitedBeforeStop'])

    def test_capture_starts_and_stops_while_another_observer_thread_is_running(self):
        stop = threading.Event(); entered = threading.Event()
        def observer():
            entered.set(); stop.wait(10)
        thread = threading.Thread(target=observer); thread.start()
        try:
            self.assertTrue(entered.wait(2))
            with tempfile.TemporaryDirectory() as directory:
                log = self.launch(directory, 'import time;print("during packet observation");time.sleep(60)')
                try:
                    self.wait_output(log)
                    self.assertTrue(thread.is_alive())
                    self.assertTrue(log.finish()['complete'])
                    self.assertIsNotNone(log.child.poll())
                finally:
                    log.finish()
        finally:
            stop.set(); thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_real_file_limit_keeps_truncated_capture_incomplete(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guest_log, 'MAX_BYTES', 1024):
            log = self.launch(directory, 'import os;os.write(1,b"x"*4096);os.write(1,b"y")')
            log.child.wait(timeout=5)
            result = log.finish()
            self.assertFalse(result['complete'])
            self.assertEqual(log.stdout.stat().st_size, 1024)
            self.assertEqual(result['maximumBytesPerFile'], 1024)

    def test_recovery_timeline_and_sticky_survive_failed_recovery_or_interrupt(self):
        for failure in [RuntimeError('recovery failed'), KeyboardInterrupt()]:
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as directory:
                marker = pathlib.Path(directory)/'phase'
                body = ('import pathlib,time; p=pathlib.Path('+repr(str(marker))+'); old=""; print("history")\n'
                        'while True:\n'
                        ' value=p.read_text() if p.exists() else ""\n'
                        ' if value != old: print(value); old=value\n'
                        ' time.sleep(.01)')
                log = self.launch(directory, body)
                reads = []
                def read(label, command):
                    reads.append(label)
                    self.assertIsNone(log.child.poll())
                    return json.dumps(dict(schema=1, sticky={'mac': 'WAN2'}, assignedAt={'mac': 10}, held={})).encode()
                vm = self.vm(read)
                try:
                    self.wait_output(log)
                    first = log.sticky(vm, 'boot-sticky-at-failure')
                    with self.assertRaises(type(failure)):
                        with log.recovery(vm, 'boot'):
                            self.assertIsNone(log.child.poll())
                            marker.write_text('recovery timeline')
                            until = time.monotonic()+5
                            while 'recovery timeline' not in log.stdout.read_text():
                                if time.monotonic() > until: self.fail('recovery output missing')
                                time.sleep(.01)
                            raise failure
                    self.assertTrue(first['complete'])
                    self.assertEqual(reads, ['boot-sticky-at-failure', 'boot-sticky-after-recovery'])
                    self.assertTrue(log.result['complete'])
                    self.assertFalse(log.result['acceptance'])
                    self.assertIn('recovery timeline', log.stdout.read_text())
                    self.assertIsNotNone(log.child.poll())
                finally:
                    log.finish()

    def test_sticky_read_error_is_separate_and_child_is_stopped_after_recovery(self):
        for failure in [ValueError('unread state'), KeyboardInterrupt()]:
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as directory:
                log = self.launch(directory, 'import time;print("history");time.sleep(60)')
                calls = []
                def read(label, command):
                    calls.append(label)
                    raise failure
                vm = self.vm(read)
                try:
                    self.wait_output(log)
                    first = log.sticky(vm, 'boot-sticky-at-failure')
                    self.assertFalse(first['complete'])
                    with log.recovery(vm, 'boot'):
                        self.assertIsNone(log.child.poll())
                    self.assertFalse(log.result['complete'])
                    self.assertEqual(len(log.result['stickyCaptures']), 2)
                    self.assertTrue(all('error' in row for row in log.result['stickyCaptures']))
                    self.assertEqual(calls, ['boot-sticky-at-failure', 'boot-sticky-after-recovery'])
                    self.assertIsNotNone(log.child.poll())
                finally:
                    log.finish()

    def test_malformed_sticky_state_cannot_report_a_complete_capture(self):
        for raw in [b'', b'{}', b'{"schema":true,"sticky":{},"assignedAt":{},"held":{}}']:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as directory:
                log = self.launch(directory, 'import time;print("history");time.sleep(60)')
                try:
                    self.wait_output(log)
                    result = log.sticky(self.vm(lambda *args: raw), 'boot-sticky-at-failure')
                    self.assertFalse(result['complete'])
                    self.assertIn('error', result)
                    self.assertFalse(log.finish()['complete'])
                    self.assertIsNotNone(log.child.poll())
                finally:
                    log.finish()

    def test_sticky_stderr_or_nonzero_exit_is_unread_even_with_valid_json(self):
        raw = b'{"schema":1,"sticky":{},"assignedAt":{},"held":{}}'
        for code, errors in [(1, b''), (0, b'partial read')]:
            with self.subTest(code=code, errors=errors), tempfile.TemporaryDirectory() as directory:
                log = self.launch(directory, 'import time;print("history");time.sleep(60)')
                try:
                    self.wait_output(log)
                    vm = SimpleNamespace(run=lambda *args, **kwargs:
                                         SimpleNamespace(stdout=raw, stderr=errors, returncode=code))
                    self.assertFalse(log.sticky(vm, 'boot-sticky-at-failure')['complete'])
                    self.assertFalse(log.finish()['complete'])
                finally:
                    log.finish()

    def test_interrupt_while_stopping_child_forces_cleanup_and_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            log = self.launch(directory, 'import time;print("history");time.sleep(60)')
            try:
                self.wait_output(log)
                real_wait = log.child.wait
                with patch.object(log.child, 'wait', side_effect=[KeyboardInterrupt(), None]):
                    result = log.finish()
                real_wait(timeout=5)
                self.assertFalse(result['complete'])
                self.assertTrue(result['forcedKill'])
                self.assertIsNotNone(log.child.poll())
            finally:
                log.finish()


if __name__ == '__main__':
    unittest.main()
