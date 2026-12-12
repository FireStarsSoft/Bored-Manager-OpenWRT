import copy
import os
import pathlib
import subprocess
import unittest

from lab_session import digest
from topology_switch import PACKAGES, switch_script, validate_kit


class TopologySwitchTests(unittest.TestCase):
    def test_shell_and_recovery_identity_are_pinned(self):
        original={n:'1'*64 for n in PACKAGES};candidate={n:'2'*64 for n in PACKAGES}
        script=switch_script('/root/bm-rig-topology-1234','3'*64,original,candidate)
        value=dict(schema=1,target='bm-scale-s500',ssh='127.0.0.1:2222',remote='/root/bm-rig-topology-1234',
                   backupSha256='3'*64,originalHashes=original,candidateHashes=candidate,switchSha256=digest(script.encode()))
        self.assertEqual(validate_kit(value),script)
        for mutate in [lambda v:v.update(ssh='192.0.2.1:22'),lambda v:v.update(remote='/etc/config'),
                       lambda v:v['candidateHashes'].update(network='4'*64),lambda v:v.update(switchSha256='0'*64),
                       lambda v:v['originalHashes'].pop('bm_agent')]:
            bad=copy.deepcopy(value);mutate(bad)
            with self.assertRaises(ValueError):validate_kit(bad)

    @unittest.skipIf(os.name=='nt','requires the real POSIX shell gate')
    def test_switch_has_real_posix_shell_syntax(self):
        script=switch_script('/root/bm-rig-topology-1234','3'*64,{n:'1'*64 for n in PACKAGES},{n:'2'*64 for n in PACKAGES})
        subprocess.run(['sh','-n'],input=script.encode(),check=True,capture_output=True,timeout=5)

    def test_no_unbounded_deletion_or_foreign_boot_assumptions(self):
        # Reboot changes boot_id. Only the fixed private VM, paths and bytes
        # authorize restore; a script tied to the old boot cannot recover it.
        text=switch_script('/root/bm-rig-topology-1234','3'*64,{n:'1'*64 for n in PACKAGES},{n:'2'*64 for n in PACKAGES})
        # Only the explicit four-argument owned mode pins a boot. The legacy
        # one-argument watchdog restoration remains usable after guest reboot.
        self.assertIn('if [ "$#" != 1 ] && [ "$#" != 0 ]; then',text)
        self.assertEqual(text.count('cat /proc/sys/kernel/random/boot_id'),2)
        self.assertIn('(sleep 3; reboot)',text)
        self.assertNotIn('rm -',text)
        self.assertIn('candidate-attempted',text)
        self.assertIn('wanbind-rig_multi1.json',text)
        self.assertIn('wanbind-rig_multi2.json',text)


if __name__=='__main__':unittest.main()
