#!/usr/bin/env python3
"""Restore pinned guest configuration if the topology controller disappears.

This process survives guest reboots. It never kills the controller, changes
firmware or treats emergency restoration as successful workload acceptance.
"""
import argparse
import json
import os
import pathlib
import runpy
import time

from lab_session import LabSession, digest
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, target_lock
from topology_switch import validate_kit
from topology_owned_boot import recovery_lock,topology_disarm,verify_recovery_generation
from host_peer import read_file
from rig_runner import source_hashes

ALIVE=runpy.run_path(str(RIG/'vm-resume-watchdog.py'))['controller_alive']


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['profile','kit','kit-sha256','directory']:p.add_argument('--'+n,required=True)
    for n in ['controller-pid','controller-start']:p.add_argument('--'+n,type=int,required=True)
    args=p.parse_args();profile=load_profile(args.profile);kit_file=pathlib.Path(args.kit)
    if os.geteuid()!=0 or profile['role']!='scale' or fingerprint(kit_file)!=args.kit_sha256:
        p.error('root, scale VM and pinned kit required')
    kit=json.loads(kit_file.read_text());validate_kit(kit)
    directory=pathlib.Path(args.directory)
    if (directory.resolve()!=directory or not directory.is_dir() or not directory.is_relative_to(pathlib.Path(profile['rigRoot'])/'recovery')
            or (directory/'watchdog.json').exists() or not ALIVE(args.controller_pid,args.controller_start)):
        p.error('private new watchdog output and live controller required')
    result=dict(schema=1,armed=False,fired=False,complete=False,recoveryPending=True,kitSha256=args.kit_sha256)
    kit_pin=read_file(kit_file)[1];source=source_hashes()
    controller=dict(pid=args.controller_pid,start=args.controller_start)
    lock_record=(pathlib.Path(profile['rigRoot'])/'work/bm-test.lock').stat()
    lock_identity=dict(device=lock_record.st_dev,inode=lock_record.st_ino)
    def recheck():
        if read_file(kit_file)[1]!=kit_pin or source_hashes()!=source:
            raise ValueError('topology watchdog kit/source changed')
        validate_kit(kit)
        verify_recovery_generation(profile,kit.get('recoveryIdentity'))
    def disarmed():return topology_disarm(directory,kit_pin,controller)
    try:
        recheck();result.update(armed=True,recoveryIdentity=kit['recoveryIdentity'])
        save_json(directory/'watchdog.json',result)
        while True:
            stopped=disarmed()
            if stopped:result.update(complete=True,recoveryPending=False,**stopped);return 0
            if not ALIVE(args.controller_pid,args.controller_start):break
            time.sleep(1)
        result['fired']=True;save_json(directory/'watchdog.json',result)
        with recovery_lock(profile,recheck,disarmed,expected=lock_identity) as lease:
            if lease is None:
                result.update(complete=True,recoveryPending=False,**disarmed());return 0
            child=dict(complete=False);out=directory/'emergency';out.mkdir(mode=0o700)
            vm=LabSession(profile,out,child);vm.ownership()
            command="echo '"+kit['switchSha256']+'  '+kit['remote']+"/switch.sh' | sha256sum -c - && sh "+kit['remote']+'/switch.sh original'
            vm.console(command,'restore-original',before_send=recheck)
            result.update(complete=True,exitReason='controller-exited',guestRestoreLaunched=True,
                          limitation='configuration restored and reboot requested; DHCP, host cleanup and forwarding require verification')
        return 0
    except Exception as error:result['error']=f'{type(error).__name__}: {error}';return 1
    finally:save_json(directory/'watchdog.json',result)


if __name__=='__main__':raise SystemExit(main())
