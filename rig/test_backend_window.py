import copy
import json
import os
import pathlib
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest

from lab_session import digest

RIG = pathlib.Path(__file__).parent
WINDOW = runpy.run_path(str(RIG/'backend-window.py'))
BOOT = '11111111-2222-3333-4444-555555555555'
ORIGINAL = b"config main 'main'\n\toption native '0'\n\toption interval '30'\n"
CANDIDATE = ORIGINAL.replace(b"native '0'", b"native '1'")


class BackendWindowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.remote = self.root/'remote'; self.remote.mkdir()
        (self.remote/'candidate').mkdir()
        self.config = self.root/'config'; self.config.mkdir()
        self.live = self.config/'bm_agent'; self.live.write_bytes(ORIGINAL)
        self.live.chmod(0o640)
        (self.remote/'original.config').write_bytes(ORIGINAL)
        (self.remote/'original.config').chmod(0o640)
        (self.remote/'candidate/bm_agent').write_bytes(CANDIDATE)
        (self.remote/'config.sha256').write_text(digest(ORIGINAL)+'  original.config\n'+digest(CANDIDATE)+'  candidate/bm_agent\n')
        (self.root/'hostname').write_text('bm-scale-s500\n')
        (self.root/'boot').write_text(BOOT+'\n')
        self.bin = self.root/'bin'; self.bin.mkdir()
        self.init = self.root/'init'; self.init.mkdir()
        self.log = self.root/'restarts'
        self.fail = self.root/'fail-once'
        uci = self.bin/'uci'
        uci.write_text('#!/bin/sh\nexit 0\n'); uci.chmod(0o755)
        for name in ['bm-agent', 'bm-pppoe', 'bm-wanbind']:
            service = self.init/name
            service.write_text('#!/bin/sh\n'
                + '[ "$PKG_UPGRADE:$1" = 1:restart ] || exit 90\n'
                + 'echo '+name+' >> '+shlex.quote(str(self.log))+'\n'
                + ('if [ -f '+shlex.quote(str(self.fail))+' ]; then rm '+shlex.quote(str(self.fail))+'; exit 3; fi\n' if name == 'bm-agent' else '')
                + 'exit 0\n')
            service.chmod(0o755)
        # Execute the generated shell against real temporary files and system
        # checksum/flock/copy/move utilities. Only machine paths and services
        # are rebound; production has no option accepting these fixture paths.
        script = WINDOW['switch_script']('/tmp/bm-rig-transition-123', BOOT, digest(ORIGINAL), digest(CANDIDATE))
        for before, after in [('/tmp/bm-rig-transition-123', str(self.remote)),
                ('/proc/sys/kernel/hostname', str(self.root/'hostname')),
                ('/proc/sys/kernel/random/boot_id', str(self.root/'boot')),
                ('/etc/config', str(self.config)), ('/etc/init.d', str(self.init))]:
            script = script.replace(before, after)
        self.script = self.root/'switch.sh'; self.script.write_text(script)

    def switch(self, mode):
        return subprocess.run(['sh', '-c', 'sh "$1" "$2" 9>"$3"', 'fixture', str(self.script), mode,
                               str(self.remote/'lock')], capture_output=True,
                              env={**os.environ, 'PATH': str(self.bin)+':'+os.environ['PATH']}, timeout=10)

    def test_switch_and_rollback_preserve_bytes_mode_and_restart_without_flush(self):
        self.assertEqual(self.switch('verify').returncode, 0)
        self.assertFalse(self.log.exists())
        self.assertEqual(self.switch('bmfast').returncode, 0)
        self.assertEqual(self.live.read_bytes(), CANDIDATE)
        self.assertEqual(self.live.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.switch('original').returncode, 0)
        self.assertEqual(self.live.read_bytes(), ORIGINAL)
        self.assertEqual(self.live.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.log.read_text().splitlines(), ['bm-agent', 'bm-pppoe', 'bm-wanbind']*2)

    def test_failed_restart_is_reported_and_retry_restarts_already_restored_config(self):
        self.assertEqual(self.switch('bmfast').returncode, 0)
        self.fail.touch()
        self.assertNotEqual(self.switch('original').returncode, 0)
        self.assertEqual(self.live.read_bytes(), ORIGINAL)
        self.assertEqual(self.switch('original').returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), ['bm-agent', 'bm-pppoe', 'bm-wanbind']*3)

    def test_unknown_config_or_corrupt_backup_is_never_overwritten(self):
        unexpected = ORIGINAL+b"# external edit\n"
        self.live.write_bytes(unexpected)
        self.assertNotEqual(self.switch('bmfast').returncode, 0)
        self.assertEqual(self.live.read_bytes(), unexpected)
        self.live.write_bytes(ORIGINAL)
        (self.remote/'original.config').write_bytes(b'corrupted')
        self.assertNotEqual(self.switch('bmfast').returncode, 0)
        self.assertEqual(self.live.read_bytes(), ORIGINAL)
        self.assertFalse(self.log.exists())

    def test_symlink_pending_changes_or_wrong_identity_are_refused(self):
        self.live.unlink(); self.live.symlink_to(self.remote/'original.config')
        self.assertNotEqual(self.switch('bmfast').returncode, 0)
        self.live.unlink(); self.live.write_bytes(ORIGINAL)
        (self.bin/'uci').write_text('#!/bin/sh\necho pending\n')
        self.assertNotEqual(self.switch('bmfast').returncode, 0)
        (self.bin/'uci').write_text('#!/bin/sh\nexit 4\n')
        self.assertNotEqual(self.switch('bmfast').returncode, 0)
        (self.bin/'uci').write_text('#!/bin/sh\nexit 0\n')
        (self.root/'hostname').write_text('production\n')
        self.assertNotEqual(self.switch('bmfast').returncode, 0)
        self.assertEqual(self.live.read_bytes(), ORIGINAL)
        self.assertFalse(self.log.exists())

    def test_candidate_must_change_only_one_native_flag(self):
        check = WINDOW['only_native_changed']
        self.assertTrue(check(ORIGINAL, CANDIDATE))
        for candidate in [ORIGINAL, CANDIDATE.replace(b"'30'", b"'1'"), CANDIDATE+b'\n']:
            self.assertFalse(check(ORIGINAL, candidate))
        self.assertFalse(check(ORIGINAL+ORIGINAL, CANDIDATE+CANDIDATE))
        for index, value in [(0, '/etc'), (1, 'x'*36), (2, 'z'*64), (3, '0; reboot')]:
            args = ['/tmp/bm-rig-transition-123', BOOT, digest(ORIGINAL), digest(CANDIDATE)]
            args[index] = value
            with self.assertRaises(ValueError): WINDOW['switch_script'](*args)

    def test_result_stays_incomplete_until_all_recovery_and_input_gates_pass(self):
        report = {key: True for key in ['measurementPassed', 'rollbackProved', 'watchdogExited', 'inputsUnchanged']}
        report['children'] = [{'label': label, 'complete': True} for label in
            ['forwarding-before', 'latency', 'forwarding-after', 'forwarding-restored']]
        self.assertTrue(WINDOW['completed'](report))
        for flag in ['measurementPassed', 'rollbackProved', 'watchdogExited', 'inputsUnchanged']:
            for invalid in [False, None, 1]:
                changed = {**report, flag: invalid}
                self.assertFalse(WINDOW['completed'](changed), flag)
        for error in ['error', 'recoveryError', 'provenanceError']:
            self.assertFalse(WINDOW['completed']({**report, error: 'failed'}))
        for count in range(4):
            self.assertFalse(WINDOW['completed']({**report, 'children': report['children'][:count]}))
        for index in range(4):
            changed = copy.deepcopy(report); changed['children'][index]['complete'] = False
            self.assertFalse(WINDOW['completed'](changed))

    def test_cli_rejects_production_or_observation_before_creating_evidence(self):
        profile = self.root/'router.json'
        profile.write_text(json.dumps(dict(schema=1, role='router', name='Service router fixture',
              host='192.0.2.1', port=22, rigRoot=str(self.root))))
        out = self.root/'result'
        argv = [sys.executable, str(RIG/'backend-window.py'), '--profile', str(profile), '--out', str(out),
                '--wire-clients', 'missing', '--wan', '500', '--lan', '1000', '--backend', 'bmfast']
        for flags in [[], ['--maintenance']]:
            self.assertNotEqual(subprocess.run(argv+flags, capture_output=True).returncode, 0)
            self.assertFalse(out.exists())


if __name__ == '__main__': unittest.main()
