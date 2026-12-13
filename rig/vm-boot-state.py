#!/usr/bin/env python3
"""Capture an exact scale-VM launch descriptor, or resume that stopped VM.

Resume is a recovery primitive, not a cold-boot/SSH/workload acceptance result.
It neither shuts down a running VM nor overwrites images or configurations.
"""
import argparse
import json
import os
import pathlib
import re

from lab_session import digest
from rig_cases import RIG, load_profile
from rig_runner import save_json, target_lock
from vm_boot import capture, resume


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', choices=['capture', 'resume'], required=True)
    for name in ['profile', 'output']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--descriptor')
    parser.add_argument('--descriptor-sha256')
    parser.add_argument('--maintenance', action='store_true')
    args = parser.parse_args()
    profile = load_profile(args.profile)
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if args.phase == 'resume' and (not args.maintenance or os.geteuid() != 0 or not args.descriptor
            or not re.fullmatch(r'[0-9a-f]{64}', args.descriptor_sha256 or '')):
        parser.error('resume requires root, --maintenance and a pinned descriptor digest')
    output = pathlib.Path(args.output).resolve()
    if output.is_relative_to(RIG.parent): parser.error('output must be outside the public repository')
    spec = None
    if args.phase == 'resume':
        body = pathlib.Path(args.descriptor).read_bytes()
        if digest(body) != args.descriptor_sha256: parser.error('descriptor checksum changed')
        record = json.loads(body)
        if record.get('complete') is not True or record.get('phase') != 'capture': parser.error('descriptor capture incomplete')
        spec = record['descriptor']
        if spec.get('rigRoot') != profile['rigRoot']: parser.error('descriptor/profile roots differ')
    with output.open('x') as stream: stream.write('{}\n')
    result = dict(schema=1, phase=args.phase, complete=False, vm='bm-scale-s500', ssh='127.0.0.1:2222',
                  qualification='host process identity only; no guest/workload/recovery acceptance')
    try:
        if args.phase == 'capture': result['descriptor'] = capture(profile['rigRoot'])
        else: result['resume'] = resume(spec, launch_guard=lambda: target_lock(profile))
        result['complete'] = True
    except (Exception, KeyboardInterrupt) as error:
        result['error'] = type(error).__name__+': '+str(error)
    finally:
        save_json(output, result)
    print(json.dumps({key: result.get(key) for key in ['phase', 'complete', 'error']}))
    return 0 if result['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
