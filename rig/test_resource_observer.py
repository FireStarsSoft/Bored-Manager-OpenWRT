import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

from resource_observer import analyze, cpu_intervals, host_sample, output_limit, pressure_delta, process_cpu, softnet_delta, MAX_BYTES

RIG = pathlib.Path(__file__).parent


def cpu(t):
    return '\n'.join(name + f' {t*10} 0 {t*5} {t*70} 0 0 {t*15} 0 999 0' for name in ['cpu', 'cpu0', 'cpu1'])


def softnet(t, ids=(0, 1)):
    return '\n'.join(' '.join(f'{v:08x}' for v in [t*10, t, t*2] + [0]*8 + [4, i, 1, 3]) for i in ids)


def fixture():
    samples = [dict(kind='sample', index=i, monotonicMs=i*1000, observerMs=2, cpu=cpu(i+1),
                    softnet=softnet(i+1), pressure={'cpu': f'some avg10=0 total={i*10}'}) for i in range(3)]
    return [dict(kind='header', schema=1, boot='fixture-boot'), *samples,
            dict(kind='footer', stopped=True, samples=3, boot='fixture-boot')]


def stat(start=1, user=0, system=0):
    words = ['S'] + ['0']*24
    words[19], words[11], words[12] = str(start), str(user), str(system)
    return '42 (name with ) inside) ' + ' '.join(words)


def host_fixture():
    rows = fixture()[1:-1]
    for i, row in enumerate(rows):
        row.update(elapsedClock='CLOCK_MONOTONIC_RAW', ticksPerSecond=250,
                   processes={'qemu': {'stat': stat(user=i*125, system=i*25),
                       'threads': {'42': {'stat': stat(user=i*25)}}}})
    return rows


class ResourceObserverTests(unittest.TestCase):
    def test_per_core_cpu_uses_online_identities_and_does_not_double_count_guest(self):
        rows = cpu_intervals(cpu(1), cpu(2))
        self.assertEqual(rows['cpu1']['percentBusy'], 30)
        self.assertEqual(rows['cpu0']['percentSoftirq'], 15)
        self.assertEqual(rows['cpu1']['scope'], 'logical CPU 1')
        self.assertEqual(rows['cpu']['scope'], 'all online CPUs')
        for broken in [cpu(2).replace('cpu1', 'cpu3'), cpu(0), None, 'cpu 1 0 0 0 0 0 0 0']:
            with self.assertRaises(ValueError):
                cpu_intervals(cpu(1), broken)

    def test_softnet_uses_actual_cpu_id_not_line_number_and_keeps_wrap_unknown(self):
        rows = softnet_delta(softnet(1, (0, 7)), softnet(2, (7, 0)))
        self.assertEqual(rows['7']['dropped'], 1)
        self.assertEqual(rows['0']['timeSqueeze'], 2)
        self.assertEqual(rows['7']['backlogAfter'], 4)
        for broken in [softnet(0, (0, 7)), softnet(2, (0, 1)), softnet(2, (0, 0)), '00000000', None]:
            with self.assertRaises(ValueError):
                softnet_delta(softnet(1, (0, 7)), broken)

    def test_missing_metrics_remain_unread_and_do_not_destroy_raw_collection(self):
        rows = fixture()
        rows[2]['cpu'] = None
        rows[2]['softnet'] = None
        report = analyze(rows, guest=True)
        self.assertTrue(report['collectionComplete'])
        self.assertFalse(report['acceptance'])
        self.assertFalse(report['intervals'][0]['cpu']['read'])
        self.assertFalse(report['intervals'][0]['softnet']['read'])
        self.assertFalse(report['intervals'][0]['pressure']['memory']['read'])
        self.assertEqual(report['intervals'][0]['pressure']['cpu']['someStallMicroseconds'], 10)
        self.assertFalse(pressure_delta({'cpu': 'some total=10'}, {'cpu': 'some total=1'})['cpu']['read'])

    def test_truncation_deadline_boot_and_clock_changes_are_not_complete(self):
        for mutate in [lambda r: r.pop(), lambda r: r[-1].update(stopped=False),
                       lambda r: r[-1].update(boot='new'), lambda r: r[-1].update(samples=4),
                       lambda r: r[2].update(monotonicMs=0), lambda r: r[2].update(index=4)]:
            rows = fixture()
            mutate(rows)
            with self.assertRaises(ValueError):
                analyze(rows, guest=True)

    def test_reused_host_pid_does_not_prove_same_process(self):
        rows = host_fixture()
        self.assertTrue(analyze(rows, guest=False)['collectionComplete'])
        rows[-1]['processes']['qemu']['stat'] = stat(2)
        with self.assertRaises(ValueError):
                analyze(rows, guest=False)

    def test_process_cpu_uses_recorded_tick_frequency_and_keeps_threads_separate(self):
        result = analyze(host_fixture(), guest=False)
        qemu = result['intervals'][0]['processes']['qemu']
        self.assertEqual(qemu['cpu']['percentOfOneCpu'], 60)
        self.assertEqual(qemu['threads']['42']['percentOfOneCpu'], 10)
        self.assertEqual(process_cpu(stat(), stat(user=1000), 1000, 250)['percentOfOneCpu'], 400)
        for args in [(stat(user=2), stat(user=1), 1000, 250), (stat(), stat(start=2), 1000, 250),
                     (stat(), stat(), 0, 250), (stat(), stat(), 1000, 0), (None, stat(), 1000, 250)]:
            with self.assertRaises(ValueError):
                process_cpu(*args)

    def test_thread_churn_is_unread_and_parent_cpu_remains_independent(self):
        rows = host_fixture()
        rows[1]['processes']['qemu']['threads']['42']['stat'] = stat(start=2)
        rows[1]['processes']['qemu']['threads']['43'] = {'stat': stat()}
        result = analyze(rows, guest=False)['intervals'][0]['processes']['qemu']
        self.assertTrue(result['cpu']['read'])
        self.assertFalse(result['threads']['42']['read'])
        self.assertFalse(result['threads']['43']['read'])
        rows[1]['processes']['qemu']['stat'] = stat(user=1, system=1)
        rows[2]['processes']['qemu']['stat'] = stat(user=0, system=0)
        self.assertFalse(analyze(rows, guest=False)['intervals'][1]['processes']['qemu']['cpu']['read'])

    def test_unknown_clock_or_tick_frequency_cannot_be_assumed(self):
        for changes in [dict(elapsedClock=None), dict(elapsedClock='CLOCK_MONOTONIC'),
                        dict(ticksPerSecond=100), dict(ticksPerSecond=None), dict(monotonicMs=float('nan'))]:
            rows = host_fixture()
            rows[1].update(changes)
            with self.assertRaises(ValueError):
                analyze(rows, guest=False)

    @unittest.skipUnless(sys.platform == 'linux', 'real procfs/rlimit required')
    def test_real_host_collection_and_output_limit(self):
        a = host_sample({'test': os.getpid()})
        time.sleep(.1)
        b = host_sample({'test': os.getpid()})
        self.assertEqual(b['elapsedClock'], 'CLOCK_MONOTONIC_RAW')
        self.assertEqual(b['ticksPerSecond'], os.sysconf('SC_CLK_TCK'))
        self.assertTrue(analyze([a, b], guest=False)['collectionComplete'])
        self.assertIn(str(os.getpid()), b['processes']['test']['threads'])
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'bounded'
            with path.open('wb') as out:
                result = subprocess.run([sys.executable, '-c', "import os; [os.write(1,b'x'*1048576) for _ in range(33)]"],
                    stdout=out, stderr=subprocess.PIPE, timeout=10, preexec_fn=output_limit)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.stat().st_size, MAX_BYTES)

    @unittest.skipUnless(sys.platform == 'linux' and os.environ.get('UCODE_BIN'), 'real pinned ucode required')
    def test_real_ucode_collector_stops_and_rejects_unsafe_marker(self):
        runtime = os.environ['UCODE_BIN']
        command = [runtime]
        if os.environ.get('UCODE_FS_DIR'):
            command += ['-L', os.environ['UCODE_FS_DIR'] + '/*.so']
        command += [str(RIG / 'resource-observer.uc')]
        # The stop-marker grammar is numeric; never relax it for a test.
        root = pathlib.Path('/tmp') / ('bm-rig-transition-' + str(time.time_ns()))
        root.mkdir(mode=0o700)
        marker = root / 'resource-stop-1'
        process = None
        try:
            env = dict(os.environ, BM_RIG_RESOURCE_STOP=str(marker))
            # Match the controller's file sink: a PIPE can fill after one
            # large host netdev sample and stall a perfectly healthy sampler.
            with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
                process = subprocess.Popen(command, stdout=stdout, stderr=stderr, env=env)
                time.sleep(2.2)
                marker.touch()
                process.wait(timeout=10)
                stderr.seek(0)
                self.assertEqual(process.returncode, 0, stderr.read().decode())
                stdout.seek(0)
                rows = [json.loads(line) for line in stdout.read().splitlines()]
            self.assertTrue(analyze(rows, guest=True)['collectionComplete'])
            bad = subprocess.run(command, env=dict(env, BM_RIG_RESOURCE_STOP='/etc/config/network'), capture_output=True, timeout=5)
            self.assertNotEqual(bad.returncode, 0)
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            marker.unlink(missing_ok=True)
            root.rmdir()


if __name__ == '__main__':
    unittest.main()
