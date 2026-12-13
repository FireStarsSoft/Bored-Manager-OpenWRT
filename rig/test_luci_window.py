import copy
import pathlib
import subprocess
import tempfile
import unittest

from endurance import verdict
from luci_window import watchdog_script


class LuCIWindowTests(unittest.TestCase):
    def test_guest_watchdog_really_restores_on_timeout_and_does_not_when_disarmed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            switch = root/'switch.sh'
            switch.write_text('#!/bin/sh\n[ "$1" = original ] || exit 1\necho restored > "'+str(root/'restored')+'"\n')
            script = watchdog_script('/tmp/bm-rig-transition-123', 1).replace('/tmp/bm-rig-transition-123', str(root))
            for disarmed in [True, False]:
                if disarmed: (root/'disarm').touch()
                else: (root/'disarm').unlink()
                value = subprocess.run(['sh'], input=script, text=True, capture_output=True, timeout=8)
                self.assertEqual(value.returncode, 0, value.stderr)
                self.assertEqual((root/'restored').exists(), not disarmed)
                self.assertEqual((root/'watchdog-fired').exists(), not disarmed)
            for remote, seconds in [('/etc', 1), ('/tmp/bm-rig-transition-123', 100801), ('/tmp/bm-rig-transition-1;reboot', 1)]:
                with self.assertRaises(ValueError): watchdog_script(remote, seconds)

    def test_endurance_cannot_pass_if_luci_restore_is_missing_or_watchdog_intervened(self):
        report = dict(elapsedSeconds=100, requestedSeconds=60, observedSeconds=70,
            inputsUnchanged=True, stateProved=True, continuousIdentities=True,
            metrics={'allWindowsPassed': True, 'problems': []}, activities=[{'kind':'browser','complete':True}],
            # Aggregate verdict fixture, not a real cache/window measurement.
            windows=[{}], stickyWitnesses=[{'label':'before','complete':True},
                {'label':'window-0000-state','complete':True}])
        self.assertTrue(verdict(report)['complete'])
        report['luciWindow'] = dict(applied=True, rollbackProved=True, watchdogExited=True, watchdogFired=False)
        self.assertTrue(verdict(report)['complete'])
        missing_sticky = copy.deepcopy(report); missing_sticky.pop('stickyWitnesses')
        self.assertFalse(verdict(missing_sticky)['complete'])
        for key in report['luciWindow']:
            wrong = copy.deepcopy(report); wrong['luciWindow'][key] = not wrong['luciWindow'][key]
            self.assertFalse(verdict(wrong)['complete'], key)
        report['recoveryError'] = 'failed actual recovery'
        self.assertFalse(verdict(report)['complete'])


if __name__ == '__main__': unittest.main()
