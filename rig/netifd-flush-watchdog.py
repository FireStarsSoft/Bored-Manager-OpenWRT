#!/usr/bin/env python3
"""Restore the original scale-VM netifd if its approved trial controller dies.

The persistent guest kit survives cold boots. This does not claim DHCP or
forwarding restoration; the normal controller proves those separately.
"""
import argparse
import json
import os
import pathlib
import runpy
import time

from lab_session import LabSession
from netifd_scale import validate_kit
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, target_lock
from vm_boot import process as vm_process

ALIVE = runpy.run_path(str(RIG/'vm-resume-watchdog.py'))['controller_alive']


def running_vm(root):
    try:
        return vm_process(root)
    except FileNotFoundError:
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ['profile', 'kit', 'kit-sha256', 'directory']: parser.add_argument('--'+key, required=True)
    for key in ['controller-pid', 'controller-start']: parser.add_argument('--'+key, required=True, type=int)
    args = parser.parse_args(); profile = load_profile(args.profile)
    kit_file, directory = pathlib.Path(args.kit), pathlib.Path(args.directory)
    if os.geteuid() != 0 or profile['role'] != 'scale' or fingerprint(kit_file) != args.kit_sha256:
        parser.error('root, pinned kit and isolated scale VM required')
    kit = json.loads(kit_file.read_text()); validate_kit(kit)
    if (directory.resolve() != directory or not directory.is_dir()
            or not directory.is_relative_to(pathlib.Path(profile['rigRoot'])/'recovery')
            or (directory/'watchdog.json').exists() or not ALIVE(args.controller_pid, args.controller_start)):
        parser.error('new private output and live identified controller required')
    report = dict(schema=1, armed=True, fired=False, complete=False, kitSha256=args.kit_sha256)
    save_json(directory/'watchdog.json', report)
    try:
        while True:
            if (directory/'disarm').exists(): report.update(complete=True, exitReason='disarmed'); return 0
            if not ALIVE(args.controller_pid, args.controller_start): break
            time.sleep(1)
        report['fired'] = True; save_json(directory/'watchdog.json', report)
        if fingerprint(kit_file) != args.kit_sha256: raise ValueError('kit changed while armed')
        # The cold-boot helper owns an independent resume watchdog. Do not
        # take its lock while waiting for it to resume an already stopped VM.
        until = time.monotonic()+180
        while running_vm(pathlib.Path(profile['rigRoot'])) is None:
            if time.monotonic() >= until: raise ValueError('VM resume still pending; no file writes attempted')
            time.sleep(2)
        with target_lock(profile):
            out = directory/'emergency'; out.mkdir(mode=0o700)
            child = dict(complete=False); vm = LabSession(profile, out, child); vm.ownership()
            command = "echo '"+kit['switchSha256']+'  '+kit['remote']+"/switch.sh' | sha256sum -c - && sh "+kit['remote']+'/switch.sh recover'
            vm.console(command, 'restore-original')
            report.update(complete=True, exitReason='controller-exited', guestRestoreLaunched=True,
                limitation='original binary restored and reboot requested; fresh DHCP and forwarding still need verification')
        return 0
    except Exception as error:
        report['error'] = type(error).__name__+': '+str(error); return 1
    finally:
        save_json(directory/'watchdog.json', report)


if __name__ == '__main__': raise SystemExit(main())
