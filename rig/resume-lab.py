#!/usr/bin/env python3
"""Checkpoint stopped lab disks, then start their pinned existing VM/peer stack."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

from lab_resume import (checkpoint, start, profile_pair, lab_locks, upgrade_profile,
                        upgrade_checkpoint, upgrade_start)
from rig_cases import load_profile, RIG
from rig_runner import save_json, source_hashes
from vm_boot import file_hash


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', required=True, choices=['checkpoint','start'])
    parser.add_argument('--profile', action='append', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--upgrade-data-plane',action='store_true',help='Explicit single stopped upgrade VM with the fixed upgrade241 data plane; never pair restart')
    parser.add_argument('--peer-proof'); parser.add_argument('--peer-proof-sha256')
    parser.add_argument('--underlay'); parser.add_argument('--underlay-sha256')
    parser.add_argument('--checkpoint'); parser.add_argument('--checkpoint-sha256')
    args = parser.parse_args()
    if sys.platform != 'linux' or os.geteuid()!=0 or not args.maintenance:
        parser.error('Linux root and explicit --maintenance required for the two isolated VMs')
    profiles = (upgrade_profile if args.upgrade_data_plane else profile_pair)([load_profile(p) for p in args.profile])
    if not args.upgrade_data_plane and any('dataPlane' in p for p in profiles):
        parser.error('dataPlane profiles require explicit single-VM --upgrade-data-plane')
    out = Path(args.out).resolve()
    if out.is_relative_to(RIG.parent): parser.error('evidence must be outside source tree')
    required = (['peer_proof'] if args.upgrade_data_plane else ['peer_proof','underlay']) if args.phase=='checkpoint' else ['checkpoint']
    inputs = {}
    for key in required:
        value, pin = getattr(args,key), getattr(args,key+'_sha256')
        if not value or not re.fullmatch(r'[0-9a-f]{64}',pin or ''): parser.error('pinned --'+key.replace('_','-')+' required')
        path = Path(value).resolve()
        if file_hash(path)!=pin: parser.error('input checksum changed: '+key)
        inputs[key] = path
    out.mkdir(mode=0o700,exist_ok=False)
    report = dict(schema=1,phase=args.phase,complete=False,
        hostBoot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        profiles=profiles,sourceHashes=source_hashes(),
        qualification='host startup/SSH only; console, guest configuration, DHCP and forwarding remain separate')
    def save(): save_json(out/'result.json',report)
    save()
    try:
        memory = Path('/proc/meminfo').read_text()
        report['hostMemory'] = memory
        if int(re.search(r'MemAvailable:\s+(\d+)',memory)[1])<8*1024*1024: raise ValueError('less than 8 GiB host RAM available')
        if not os.access('/dev/kvm',os.R_OK|os.W_OK): raise ValueError('KVM unavailable')
        with lab_locks(profiles):
            if args.phase=='checkpoint':
                if args.upgrade_data_plane:upgrade_checkpoint(profiles,inputs['peer_proof'],out,report,save)
                else:checkpoint(profiles,inputs['peer_proof'],inputs['underlay'],out,report,save)
            else:
                report['checkpointSha256'] = file_hash(inputs['checkpoint'])
                (upgrade_start if args.upgrade_data_plane else start)(profiles,json.loads(inputs['checkpoint'].read_bytes()),report,save)
        report['sourceUnchanged'] = report['sourceHashes']==source_hashes()
        report['complete'] = report['sourceUnchanged']
    except (Exception,KeyboardInterrupt) as error:
        report['error'] = type(error).__name__+': '+str(error)
        report['recovery'] = 'Retain this report. Inspect created links/processes before retry; no automatic stop, image write or replay.'
    finally: save()
    print(json.dumps({k:report.get(k) for k in ['phase','complete','error']}))
    return 0 if report['complete'] else 1


if __name__=='__main__': raise SystemExit(main())
