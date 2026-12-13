import json
import pathlib
import tempfile
import types
import unittest
from unittest.mock import patch

from flow_process import FlowProcessCapture, identity, task_rows, tcp_rows


def proc_process(root, pid, parent, argv, start='100'):
    base = root/str(pid); task = base/'task'/str(pid); task.mkdir(parents=True)
    stat = f'{pid} (fixture process) S {parent} '+('0 '*17)+start+' 0\n'
    (base/'stat').write_text(stat); (base/'cmdline').write_bytes(b'\0'.join(a.encode() for a in argv)+b'\0')
    for name, value in dict(stat=stat, wchan='poll_schedule_timeout', stack='[<0>] fixture_wait\n', children='').items():
        (task/name).write_text(value)
    (base/'net').mkdir(); (base/'net/tcp').write_text('header\n')
    return base


class ProcessCaptureTests(unittest.TestCase):
    def test_thread_exit_during_stack_read_is_distinct_from_permission_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); capture, base, process, argv=self.fixture(root)
            original=pathlib.Path.read_text
            def vanished(path, *args, **kwargs):
                if path.name == 'stack': raise ProcessLookupError('thread exited')
                return original(path, *args, **kwargs)
            with patch.object(pathlib.Path, 'read_text', vanished):
                self.assertEqual(task_rows(base), [])
            def denied(path, *args, **kwargs):
                if path.name == 'stack': raise PermissionError('not permitted')
                return original(path, *args, **kwargs)
            with patch.object(pathlib.Path, 'read_text', denied), self.assertRaises(PermissionError):
                task_rows(base)

    def test_tcp_inventory_excludes_unrelated_address_and_port(self):
        text = 'header\n0: 0100400A:C350 0200400A:1234 01 a b c d e f\n'
        text += '1: 0100007F:C350 0200400A:1234 01 a b c d e f\n'
        text += '2: 0100400A:C351 0200400A:1234 01 a b c d e f\n'
        text += '3: 0100400A:C350 0300400A:1234 06 a b c d e f\n'
        result = tcp_rows(text, 50000)
        self.assertEqual(len(result['live']), 1)
        self.assertEqual(result['timeWait'], 1)
        self.assertIn('0100400A:C350', result['live'][0])

    def fixture(self, root):
        rig = root/'rig'; raw = root/'raw.json'
        argv = ['python3', str(rig/'transport-vm.py'), '--output', str(raw)]
        base = proc_process(root, 100, 50, argv)
        process = types.SimpleNamespace(pid=100, poll=lambda: None)
        capture = FlowProcessCapture(root/'process.jsonl', raw, rig, process, argv, proc=root)
        return capture, base, process, argv

    def test_only_owned_child_and_unchanged_pid_are_observed(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); capture, base, process, argv = self.fixture(root)
            self.assertEqual(identity(root, 100)['start'], '100')
            (base/'task/100/children').write_text('101 ')
            child = proc_process(root, 101, 100, ['python3', str(root/'rig/transport_client.py')])
            self.assertEqual(capture.sample()['clients'][0]['identity']['pid'], 101)
            old = (child/'stat').read_text(); (child/'stat').write_text(old.replace(' S 100 ', ' S 90 '))
            with self.assertRaisesRegex(ValueError, 'parent'): capture.sample()
            (base/'stat').write_text((base/'stat').read_text().replace(' 100 0\n', ' 200 0\n'))
            with self.assertRaisesRegex(ValueError, 'PID/start'): capture.sample()

    def test_wrong_command_and_output_are_rejected_before_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); capture, base, process, argv=self.fixture(root)
            for changed in [argv[:-1]+['/other/raw.json'], ['python3','unrelated.py','--output',str(capture.raw)]]:
                with self.assertRaisesRegex(ValueError, 'owned forwarding'):
                    FlowProcessCapture(root/'other', capture.raw, capture.rig, process, changed, proc=root)

    def test_byte_budget_or_read_error_cannot_be_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); capture, base, process, argv=self.fixture(root)
            with patch('flow_process.MAX_BYTES', 1):
                capture.start(); capture.thread.join(2)
            self.assertFalse(capture.finish()['complete'])
            self.assertEqual(capture.report['endReason'], 'byte-limit')
            self.assertEqual(capture.output.read_text(), '')
            capture.output=root/'second.jsonl'
            with patch.object(capture, 'sample', side_effect=PermissionError('stack unread')):
                capture.stop.clear(); capture.start(); capture.thread.join(2)
            self.assertIn('PermissionError', capture.finish()['errors'][0])

    def test_child_exit_closes_observer_without_touching_process(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); capture, base, process, argv=self.fixture(root)
            capture.start()
            # Wait for the first sample, then model the child finishing normally.
            for _ in range(100):
                if capture.report['samples']: break
                capture.stop.wait(.01)
            process.poll=lambda: 0
            capture.thread.join(2)
            report=capture.finish()
            self.assertTrue(report['complete']); self.assertTrue(capture.stream.closed)
            self.assertEqual(report['endReason'], 'child-exited')
            self.assertTrue(json.loads(capture.output.read_text().splitlines()[0])['tasks'])


if __name__ == '__main__': unittest.main()
