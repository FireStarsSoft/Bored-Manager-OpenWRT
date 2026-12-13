import copy
import contextlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import vm_boot


class BootDescriptorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name); self.root = self.base/'bm-rig'; self.work = self.root/'work'; self.work.mkdir(parents=True)
        self.proc = self.base/'proc'; self.proc.mkdir()
        self.exe = self.base/'qemu-system-x86_64'; self.exe.write_bytes(b'pinned fixture executable')
        self.image = self.work/'openwrt.img'; self.image.write_bytes(b'fixture raw disk')
        self.argv = vm_boot.reference_argv(self.root)
        self.make_process(100, 10)
        self.spec = vm_boot.capture(self.root, self.proc)

    def make_process(self, pid, start):
        directory = self.proc/str(pid); directory.mkdir()
        (directory/'cmdline').write_bytes(b'\0'.join(s.encode() for s in self.argv)+b'\0')
        (directory/'stat').write_text(f'{pid} (qemu-system-x86) '+' '.join(['S']+['0']*18+[str(start)]))
        (directory/'status').write_text('Uid:\t'+('\t'.join([str(os.getuid())]*4))+'\n')
        (directory/'exe').symlink_to(self.exe); (directory/'cwd').symlink_to('/')
        (directory/'fd').mkdir()
        (self.work/'qemu.pid').write_text(str(pid)+'\n')

    def stop_fixture(self):
        shutil.rmtree(self.proc/'100')

    def test_capture_records_exact_resources_macs_ports_and_resume_is_a_noop_if_running(self):
        self.assertEqual(self.spec['argv'][self.spec['argv'].index('-m')+1], '2048')
        self.assertEqual(self.spec['argv'][self.spec['argv'].index('-smp')+1], '2')
        self.assertIn('user,id=management,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:18080-:80', self.spec['argv'])
        for role, suffix in [('lan', '01'), ('management', '02'), ('carrier', '03')]:
            self.assertIn(f'virtio-net-pci,netdev={role},mac=52:54:00:50:00:{suffix}', self.spec['argv'])
        with patch.object(vm_boot.subprocess, 'run') as run:
            value = vm_boot.resume(self.spec, self.proc)
            self.assertTrue(value['alreadyRunning']); self.assertFalse(value['launched']); run.assert_not_called()

    def test_changed_launch_descriptor_image_and_executable_fail_before_launch(self):
        for old, new in [('2048', '1024'), ('2', '4'), ('host', 'max'),
                         ('virtio-net-pci,netdev=lan,mac=52:54:00:50:00:01', 'virtio-net-pci,netdev=lan'),
                         ('-daemonize', '-S')]:
            changed = copy.deepcopy(self.spec); changed['argv'][changed['argv'].index(old)] = new
            with self.subTest(old=old), self.assertRaises(ValueError), patch.object(vm_boot.subprocess, 'run') as run:
                vm_boot.resume(changed, self.proc)
            run.assert_not_called()
        for key, value in [('cwd', '/tmp'), ('ssh', '192.0.2.1:22'), ('http', 'http://127.0.0.1:8080'),
                           ('schema', True), ('pid', 0), ('imageIdentity', {}), ('executableSha256', '0'*64)]:
            with self.subTest(key=key), self.assertRaises(ValueError): vm_boot.resume({**self.spec, key: value}, self.proc)
        self.exe.write_bytes(b'changed executable')
        with self.assertRaises(ValueError): vm_boot.resume(self.spec, self.proc)
        self.exe.write_bytes(b'pinned fixture executable'); self.image.write_bytes(b'resized disk')
        with self.assertRaises(ValueError): vm_boot.resume(self.spec, self.proc)

    def test_foreign_saved_pid_and_image_openers_never_get_killed_or_overwritten(self):
        (self.proc/'100/cmdline').write_bytes(b'/usr/bin/other-program\0')
        with patch.object(vm_boot.subprocess, 'run') as run, self.assertRaisesRegex(ValueError, 'saved PID'):
            vm_boot.resume(self.spec, self.proc)
        run.assert_not_called(); self.stop_fixture()
        reader = self.proc/'101/fd'; reader.mkdir(parents=True)
        # A different hardlink name still refers to the same backing inode.
        linked = self.base/'backup-source'; os.link(self.image, linked); (reader/'5').symlink_to(linked)
        self.assertEqual(vm_boot.image_openers(self.image, self.proc), [101])
        with patch.object(vm_boot.subprocess, 'run') as run, self.assertRaisesRegex(ValueError, 'image is open'):
            vm_boot.resume(self.spec, self.proc)
        run.assert_not_called(); self.assertEqual(self.image.read_bytes(), b'fixture raw disk')

    def test_stopped_vm_launches_literal_pinned_arguments_and_requires_new_identity(self):
        self.stop_fixture()
        def launch(argv, **kwargs):
            self.assertEqual(argv, [str(self.exe), *self.argv[1:]])
            self.assertEqual(kwargs['cwd'], '/')
            self.assertNotIn('shell', kwargs)
            self.make_process(101, 20)
            return subprocess.CompletedProcess(argv, 0, b'', b'')
        with patch.object(vm_boot.subprocess, 'run', side_effect=launch) as run:
            value = vm_boot.resume(self.spec, self.proc)
        self.assertEqual(run.call_count, 1)
        self.assertTrue(value['launched']); self.assertFalse(value['alreadyRunning']); self.assertEqual(value['process']['pid'], 101)
        self.assertEqual(self.image.read_bytes(), b'fixture raw disk')

    def test_failed_start_and_unsafe_control_paths_stay_failed(self):
        self.stop_fixture()
        with patch.object(vm_boot.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, b'', b'file locked')):
            with self.assertRaisesRegex(RuntimeError, 'file locked'): vm_boot.resume(self.spec, self.proc)
        (self.work/'console-control.sock').symlink_to(self.base/'unrelated')
        with patch.object(vm_boot.subprocess, 'run') as run, self.assertRaisesRegex(ValueError, 'symlinked'):
            vm_boot.resume(self.spec, self.proc)
        run.assert_not_called()
        for root in ['/', '/etc', '/tmp/../bm-rig', '/tmp/bm-rig; echo unsafe']:
            with self.assertRaises(ValueError): vm_boot.reference_argv(root)

    def test_launch_guard_blocks_mutation_and_rechecks_process_after_acquiring_lock(self):
        self.stop_fixture()
        @contextlib.contextmanager
        def blocked():
            raise RuntimeError('another task owns this VM')
            yield
        with patch.object(vm_boot.subprocess, 'run') as run, self.assertRaisesRegex(RuntimeError, 'another task'):
            vm_boot.resume(self.spec, self.proc, launch_guard=blocked)
        run.assert_not_called()
        @contextlib.contextmanager
        def appeared():
            self.make_process(101, 20)
            yield
        with patch.object(vm_boot.subprocess, 'run') as run:
            result = vm_boot.resume(self.spec, self.proc, launch_guard=appeared)
        self.assertTrue(result['alreadyRunning']); self.assertFalse(result['launched']); run.assert_not_called()


if __name__ == '__main__': unittest.main()
