"""Temporary, pinned LuCI backport around an isolated endurance run.

The existing signed artifact and recovery switch are reused unchanged. The
guest watchdog restores the original even if the host controller disappears.
"""
import os
import pathlib
import re
import runpy
import time

from daemon_recovery import identities as daemon_identities
from lab_session import digest
from luci_artifact import stage_and_check, verified_files
from network_recovery import kernel_proof, platform_identities
from rig_cases import RIG
from rig_runner import fingerprint, save_json

STATS = runpy.run_path(str(RIG/'luci-stats-vm.py'))


def watchdog_script(remote, seconds):
    if not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote) or type(seconds) is not int or not 1 <= seconds <= 100800:
        raise ValueError('bounded watchdog duration and owned temporary directory required')
    return f'''#!/bin/sh
set -eu
trap '' HUP
echo $$ > {remote}/watchdog.pid
start=$(cut -d. -f1 /proc/uptime)
while [ ! -f {remote}/disarm ]; do
now=$(cut -d. -f1 /proc/uptime)
if [ "$((now-start))" -ge {seconds} ]; then
echo fired > {remote}/watchdog-fired
sh {remote}/switch.sh original
exit 0
fi
sleep 2
done
'''


class LuCIWindow:
    def __init__(self, vm, reader, preparation, artifact, usign, seconds):
        self.vm, self.reader = vm, reader
        self.preparation, self.artifact, self.usign = preparation, artifact, usign
        self.original, self.patched = STATS['preparation'](preparation)
        verified_files(artifact, self.original, self.patched)
        if not pathlib.Path(usign).is_file(): raise ValueError('existing host usign required')
        self.seconds, self.armed, self.trust = seconds, False, None
        self.inputs = {str(pathlib.Path(preparation).resolve()): fingerprint(preparation),
                       str(pathlib.Path(artifact).resolve()/'bm-luci-backport.json'): fingerprint(pathlib.Path(artifact)/'bm-luci-backport.json')}
        self.report = {'originalSha256': digest(self.original), 'patchedSha256': digest(self.patched),
                       'rollbackProved': False, 'watchdogExited': False, 'watchdogFired': None, 'inputs': self.inputs}
        vm.report['luciWindow'] = self.report

    def check_state(self, label, expected):
        current = self.reader.read(label)
        for key, value in self.before['snapshot'].items():
            if key not in ['luci', 'rules', 'routes', 'links', 'vlans']:
                self.vm.check(label+' preserves '+key, current['snapshot'][key] == value)
        self.vm.check(label+' LuCI bytes', self.vm.read(label+'-file', 'cat '+STATS['TARGET']) == expected)
        self.vm.check(label+' LuCI metadata', self.vm.read(label+'-metadata', STATS['METADATA']) == self.metadata)
        self.vm.check(label+' module processes continuous', daemon_identities(current['daemons']) == daemon_identities(self.before['daemons']))
        # rpcd is restarted only outside the measured interval; platform
        # readers cover netifd/ubusd, which must not restart. The endurance
        # telemetry separately checks dnsmasq/odhcpd within the interval.
        self.vm.check(label+' platform processes continuous', platform_identities(current['platform']) == platform_identities(self.before['platform']))
        proof = kernel_proof(self.before['snapshot'], current['snapshot'], self.before['inventory'], current['inventory'], require_recreated=False)
        save_json(self.vm.out/(label+'-kernel-proof.json'), proof)

    def apply(self):
        vm = self.vm
        self.before = self.reader.read('luci-window-before')
        board = vm.call('luci-window-board', 'system', 'board')
        vm.check('LuCI window pinned isolated firmware', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                 and board['release']['version'] == '25.12.5' and board['release']['target'] == 'x86/64'
                 and board['release']['revision'] == 'r33051-f5dae5ece4')
        vm.check('LuCI window original bytes', vm.read('luci-window-original', 'cat '+STATS['TARGET']) == self.original)
        self.metadata = vm.read('luci-window-metadata', STATS['METADATA'])
        vm.check('LuCI window regular root-owned file', self.metadata.strip() in [b'644:0:0', b'755:0:0'])
        vm.console('true', 'luci-window-console')
        vm.run('luci-window-stage', 'umask 077; mkdir '+vm.remote+' && cp -p '+STATS['TARGET']+' '+vm.remote+'/original.uc')
        vm.upload('patched.uc', self.patched)
        vm.upload('files.sha256', (digest(self.original)+'  original.uc\n'+digest(self.patched)+'  patched.uc\n').encode())
        private = vm.root/'recovery'/vm.stamp
        private.mkdir(parents=True, exist_ok=False, mode=0o700)
        for name, body in [('original.uc', self.original), ('patched.uc', self.patched)]:
            (private/name).write_bytes(body); os.chmod(private/name, 0o600)
        script = STATS['switch_script'](vm.remote, vm.hostname, self.before['snapshot']['boot'].strip(), digest(self.original), digest(self.patched))
        wrapper = '#!/bin/sh\nsh '+vm.remote+'/switch-body.sh "$@" 9>'+vm.remote+'/switch.lock\n'
        for name, body in [('switch-body.sh', script), ('switch.sh', wrapper), ('watchdog.sh', watchdog_script(vm.remote, self.seconds))]:
            vm.upload(name, body.encode()); (private/name).write_text(body)
        self.report['privateBackup'] = str(private)
        vm.run('luci-window-syntax', 'sh -n '+vm.remote+'/switch-body.sh && sh -n '+vm.remote+'/watchdog.sh && ucode -c -o /dev/null '+vm.remote+'/patched.uc')
        vm.console('sh '+vm.remote+'/switch.sh verify', 'luci-window-verify')
        self.armed = True
        vm.run('luci-window-watchdog', 'sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &')
        time.sleep(1)
        vm.run('luci-window-watchdog-alive', 'kill -0 $(cat '+vm.remote+'/watchdog.pid)')
        installer, self.trust = stage_and_check(vm, self.artifact, self.usign, self.original, self.patched)
        vm.run('luci-window-signed-apply', installer+' apply '+self.trust)
        vm.run('luci-window-restart', '/etc/init.d/rpcd restart')
        time.sleep(3)
        value = vm.call('luci-window-stats', 'luci', 'getOdhcp6cStats')
        vm.check('LuCI window stats readable', isinstance(value.get('result'), dict))
        self.check_state('luci-window-applied', self.patched)
        self.report['applied'] = True; vm.save()

    def restore(self):
        vm = self.vm
        if self.armed:
            vm.console('sh '+vm.remote+'/switch.sh original', 'luci-window-restore')
            time.sleep(3)
            self.check_state('luci-window-restored', self.original)
            self.report['rollbackProved'] = True
            fired = vm.read('luci-window-watchdog-status', 'if [ -e '+vm.remote+'/watchdog-fired ]; then echo fired; else echo untouched; fi').strip()
            self.report['watchdogFired'] = fired == b'fired'
            vm.check('LuCI window watchdog did not intervene', fired == b'untouched')
            vm.run('luci-window-disarm', 'touch '+vm.remote+'/disarm')
            time.sleep(3)
            pid = vm.read('luci-window-watchdog-pid', 'cat '+vm.remote+'/watchdog.pid').decode().strip()
            vm.check('LuCI window numeric watchdog PID', pid.isdigit())
            vm.run('luci-window-watchdog-exited', 'test ! -d /proc/'+pid)
            self.report['watchdogExited'] = True
        if 'artifact' in vm.report:
            vm.run('luci-window-remove-lab-trust', 'rm -f '+vm.remote+'/luci-trust/bm-lab.pub '+vm.remote+'/luci-lab.pub')
            vm.report['artifact']['guestLabTrustRemoved'] = True
        vm.check('LuCI window input hashes unchanged', all(fingerprint(file) == wanted for file, wanted in self.inputs.items())
                 and STATS['preparation'](self.preparation) == (self.original, self.patched))
        verified_files(self.artifact, self.original, self.patched)
        vm.save()
