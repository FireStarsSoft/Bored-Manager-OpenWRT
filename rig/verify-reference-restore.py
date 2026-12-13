#!/usr/bin/env python3
"""Read-only comparison after recovery of bm-scale-s500 :2222.

Does not change config, fix rules, renew DHCP, restart or boot the VM. A new
boot may assign different PPP addresses; original client identities, policy
and external rules still have to match the saved reference.
"""
import argparse
import json
import pathlib

from lab_session import LabSession
from cold_boot import restored_proof
from network_recovery import kernel_proof
from rig_cases import RIG,load_profile
from rig_runner import fingerprint,save_json,source_hashes,target_lock
from scale_state import ReferenceState


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out','before','before-sha256']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--rebooted',action='store_true',help='require a new kernel boot; numerical ifindices may be reused')
    args=parser.parse_args();profile=load_profile(args.profile)
    if profile['role']!='scale':parser.error('only isolated bm-scale-s500 :2222')
    before_path=pathlib.Path(args.before).resolve();out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent) or fingerprint(before_path)!=args.before_sha256:parser.error('external evidence and exact baseline hash required')
    before=json.loads(before_path.read_text());out.mkdir(mode=0o700,exist_ok=False,parents=True)
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],ssh='127.0.0.1:2222',
        baseline=dict(path=str(before_path),sha256=args.before_sha256),toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),
        scope='recovery state only; original failed case remains failed; forwarding is a separate test')
    vm=LabSession(profile,out,report)
    with target_lock(profile):
        try:
            vm.ownership();after=ReferenceState(vm,500,1000).read('after')
            for key,value in before['snapshot'].items():
                if key not in ['boot','pids','rules','routes','links','vlans']:
                    vm.check('original '+key,after['snapshot'][key]==value)
            vm.check('expected boot transition',(before['snapshot']['boot']!=after['snapshot']['boot']) is args.rebooted)
            proof=(restored_proof(before,after) if args.rebooted else
                kernel_proof(before['snapshot'],after['snapshot'],before['inventory'],after['inventory'],require_recreated=False))
            report['kernelProof']=proof;save_json(out/'kernel-proof.json',proof)
            report['complete']=True
        except Exception as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            report['inputsUnchanged']=(report['toolHashes']==source_hashes() and fingerprint(before_path)==args.before_sha256
                                       and fingerprint(args.profile)==report['profileSha256'])
            report['complete']=report['complete'] and report['inputsUnchanged'];vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','acceptance','error']}));return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
