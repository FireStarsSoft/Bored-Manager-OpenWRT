#!/usr/bin/env python3
"""Resume only the pinned scale VM if its cold-boot controller disappears."""
import argparse
import json
import os
import pathlib
import re
import time

from lab_session import digest
from measurement_quality import process_identity
from rig_cases import load_profile
from rig_runner import save_json, target_lock
from vm_boot import resume, validate


def controller_alive(pid, start_time, proc_root=pathlib.Path('/proc')):
    directory = pathlib.Path(proc_root)/str(pid)
    try:
        raw = (directory/'stat').read_text()
        identity = process_identity({'path': str(pid), 'stat': raw})
        state = raw.rsplit(')', 1)[1].split()[0]
        return identity == (str(pid), start_time) and state not in ['Z', 'X']
    except FileNotFoundError:
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'descriptor', 'descriptor-sha256', 'directory']:
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--controller-pid', type=int, required=True)
    parser.add_argument('--controller-start', type=int, required=True)
    args = parser.parse_args()
    profile = load_profile(args.profile)
    if (os.geteuid() != 0 or profile['role'] != 'scale' or args.controller_pid <= 1 or args.controller_start <= 0
            or not re.fullmatch(r'[0-9a-f]{64}', args.descriptor_sha256)):
        parser.error('root and an identified scale-VM controller/descriptor are required')
    body = pathlib.Path(args.descriptor).read_bytes()
    if digest(body) != args.descriptor_sha256: parser.error('descriptor checksum differs')
    saved = json.loads(body)
    if saved.get('complete') is not True or saved.get('phase') != 'capture': parser.error('incomplete descriptor')
    spec = saved['descriptor']; root = validate(spec)
    if root != pathlib.Path(profile['rigRoot']): parser.error('descriptor/profile roots differ')
    directory = pathlib.Path(args.directory)
    if (not directory.is_absolute() or directory.resolve() != directory or not directory.is_dir()
            or not directory.is_relative_to(root/'recovery') or (directory/'watchdog.json').exists()):
        parser.error('new watchdog report in a private recovery directory required')
    if not controller_alive(args.controller_pid, args.controller_start): parser.error('controller is not alive')
    result = dict(schema=1, vm='bm-scale-s500', ssh='127.0.0.1:2222', armed=True, fired=False, complete=False)
    save_json(directory/'watchdog.json', result)
    deadline = time.monotonic()+1800
    try:
        while time.monotonic() < deadline:
            if (directory/'disarm').exists():
                result.update(complete=True, exitReason='disarmed'); return 0
            if not controller_alive(args.controller_pid, args.controller_start):
                # Acquiring the shared lock ensures no other task is changing
                # the image. It is never inherited from the vanished parent.
                result['fired'] = True; save_json(directory/'watchdog.json', result)
                if digest(pathlib.Path(args.descriptor).read_bytes()) != args.descriptor_sha256:
                    raise ValueError('descriptor changed while watchdog was armed')
                result['resume'] = resume(spec, launch_guard=lambda: target_lock(profile))
                result.update(complete=True, exitReason='controller-exited'); return 0
            time.sleep(1)
        result['error'] = 'watchdog expired while controller remained alive'; return 1
    except Exception as error:
        result['error'] = type(error).__name__+': '+str(error); return 1
    finally:
        save_json(directory/'watchdog.json', result)


if __name__ == '__main__': raise SystemExit(main())
