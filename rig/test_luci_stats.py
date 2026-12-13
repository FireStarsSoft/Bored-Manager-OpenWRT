import hashlib
import json
import os
import pathlib
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest

from lab_session import LabSession

RIG = pathlib.Path(__file__).parent
PREPARE = runpy.run_path(str(RIG/'prepare-luci-stats.py'))
VM = runpy.run_path(str(RIG/'luci-stats-vm.py'))
BOOT = '11111111-2222-3333-4444-555555555555'
ORIGINAL = PREPARE['ORIGINAL_SHA256']


class LuCIStatsTests(unittest.TestCase):
    def test_other_firmware_source_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'checksum'):
            PREPARE['prepare'](b'not the reviewed firmware')

    def test_two_lab_sessions_bind_identity_port_ram_and_console(self):
        with tempfile.TemporaryDirectory() as directory:
            common = dict(rigRoot=directory, host='127.0.0.1', identity='/private/key', knownHosts='/private/hosts')
            for role, port, ram, console in [('scale', 2222, b'2048', 'console-control.sock'),
                                             ('upgrade', 2223, b'1024', 'console.sock')]:
                session = LabSession(dict(common, role=role, port=port), directory, {})
                self.assertEqual(session.ram, ram)
                self.assertEqual(session.serial.name, console)
                self.assertIn(str(port), session.ssh)
            for role, port, host in [('router', 22, '192.0.2.1'), ('scale', 2223, '127.0.0.1'),
                                     ('upgrade', 2222, '127.0.0.1'), ('scale', 2222, '192.0.2.1')]:
                with self.assertRaises(ValueError):
                    LabSession(dict(common, role=role, port=port, host=host), directory, {})

    def test_switch_script_is_shell_valid_and_refuses_unreviewed_restore_identity(self):
        args = ['/tmp/bm-rig-transition-123', 'bm-scale-s500', BOOT, ORIGINAL, 'f'*64]
        for hostname in ['bm-scale-s500', 'bm-upgrade-acceptance']:
            script = VM['switch_script'](args[0], hostname, *args[2:])
            checked = subprocess.run(['sh', '-n'], input=script, text=True, capture_output=True)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn('refusing overwrite', script)
            self.assertIn('mode=${1:-original}', script)
            self.assertIn('sha256sum -c files.sha256', script)
            self.assertIn('cp -p original.uc', script)
            self.assertNotIn('/etc/init.d/network', script)
        for index, value in [(0, '/etc'), (0, '/tmp/bm-rig-transition-1;reboot'), (1, 'OpenWrt'),
                              (2, 'f'*36), (3, 'e'*64), (4, 'z'*64)]:
            invalid = args.copy(); invalid[index] = value
            with self.assertRaises(ValueError): VM['switch_script'](*invalid)

    def test_production_and_observation_refused_before_output_or_contact(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = pathlib.Path(directory)/'router.json'
            profile.write_text(json.dumps(dict(schema=1, name='Service router fixture', role='router',
                 host='192.0.2.1', port=22, rigRoot=directory)))
            out = pathlib.Path(directory)/'out'
            command = [sys.executable, str(RIG/'luci-stats-vm.py'), '--profile', str(profile),
                       '--preparation', 'missing', '--out', str(out), '--node', 'missing', '--password-file', 'missing']
            for flags in [[], ['--maintenance']]:
                checked = subprocess.run(command+flags, capture_output=True)
                self.assertNotEqual(checked.returncode, 0)
                self.assertFalse(out.exists())

    def test_actual_ucode_method_handles_publishers_disappearance_and_unread_state(self):
        runtime = os.environ.get('UCODE_BIN', '/tmp/bm-ucode/build/ucode')
        # CI builds the pinned interpreter first. Missing runtime is a failure.
        self.assertTrue(pathlib.Path(runtime).is_file(), 'UCODE_BIN must name the pinned real interpreter')
        template = (RIG/'fixtures/luci-stats.uc').read_text()
        with tempfile.TemporaryDirectory() as directory:
            probe = pathlib.Path(directory)/'stats.uc'
            probe.write_text(template.replace('@@FUNCTION@@', PREPARE['function'](PREPARE['METHOD'])))
            checked = subprocess.run([runtime, str(probe)], capture_output=True, timeout=10)
            self.assertEqual(checked.returncode, 0, checked.stderr.decode())


class LuCIRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.remote = self.root/'remote'; self.remote.mkdir()
        self.original = b'original reviewed script\n'
        self.patched = b'patched reviewed script\n'
        original_hash = hashlib.sha256(self.original).hexdigest()
        patched_hash = hashlib.sha256(self.patched).hexdigest()
        for name, contents in [('original.uc', self.original), ('patched.uc', self.patched)]:
            file = self.remote/name
            file.write_bytes(contents); file.chmod(0o640)
        (self.remote/'files.sha256').write_text(original_hash+'  original.uc\n'+patched_hash+'  patched.uc\n')
        self.live = self.root/'luci'; self.live.write_bytes(self.original); self.live.chmod(0o640)
        (self.root/'hostname').write_text('bm-upgrade-acceptance\n')
        (self.root/'boot').write_text(BOOT+'\n')
        self.log = self.root/'restarts'
        self.fail_marker = self.root/'fail-once'
        service = self.root/'rpcd'
        service.write_text('#!/bin/sh\n[ "$1" = restart ] || exit 90\n'
            + 'echo restart >> '+shlex.quote(str(self.log))+'\n'
            + 'if [ -f '+shlex.quote(str(self.fail_marker))+' ]; then rm '+shlex.quote(str(self.fail_marker))+'; exit 3; fi\n')
        service.chmod(0o755)
        # Run the generated shell with actual checksums/flock/copy/move; only
        # machine paths, fixture bytes and the rpcd executable are rebound.
        script = VM['switch_script']('/tmp/bm-rig-transition-123', 'bm-upgrade-acceptance',
                                     BOOT, ORIGINAL, patched_hash)
        for before, after in [('/tmp/bm-rig-transition-123', str(self.remote)),
                ('/proc/sys/kernel/hostname', str(self.root/'hostname')),
                ('/proc/sys/kernel/random/boot_id', str(self.root/'boot')),
                (VM['TARGET'], str(self.live)), ('/etc/init.d/rpcd', str(service)),
                (ORIGINAL, original_hash)]:
            script = script.replace(before, after)
        self.script = self.root/'switch.sh'; self.script.write_text(script)

    def switch(self, mode):
        return subprocess.run(['sh', '-c', 'sh "$1" "$2" 9>"$3"', 'fixture', str(self.script),
                               mode, str(self.remote/'lock')], capture_output=True, timeout=10)

    def test_transition_and_recovery_preserve_bytes_and_permissions(self):
        self.assertEqual(self.switch('patched').returncode, 0)
        self.assertEqual(self.live.read_bytes(), self.patched)
        self.assertEqual(self.live.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.switch('original').returncode, 0)
        self.assertEqual(self.live.read_bytes(), self.original)
        self.assertEqual(self.live.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.log.read_text().splitlines(), ['restart', 'restart'])

    def test_retry_restarts_rpcd_after_file_was_restored_but_restart_failed(self):
        self.assertEqual(self.switch('patched').returncode, 0)
        self.fail_marker.touch()
        self.assertNotEqual(self.switch('original').returncode, 0)
        self.assertEqual(self.live.read_bytes(), self.original)
        self.assertEqual((self.remote/'last-switch').read_text().strip(), 'patched')
        self.assertEqual(self.switch('original').returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), ['restart']*3)
        self.assertEqual((self.remote/'last-switch').read_text().strip(), 'original')

    def test_verify_never_restarts_and_unknown_file_or_backup_is_refused(self):
        self.assertEqual(self.switch('verify').returncode, 0)
        self.assertFalse(self.log.exists())
        self.live.write_bytes(b'unknown live edit\n')
        self.assertNotEqual(self.switch('original').returncode, 0)
        self.assertEqual(self.live.read_bytes(), b'unknown live edit\n')
        self.live.write_bytes(self.original)
        (self.remote/'original.uc').write_bytes(b'corrupt backup\n')
        self.assertNotEqual(self.switch('patched').returncode, 0)
        self.assertEqual(self.live.read_bytes(), self.original)
        self.assertFalse(self.log.exists())


if __name__ == '__main__': unittest.main()
