#!/usr/bin/env python3
"""Prepare, temporarily enable or restore shared WSL neighbor headroom.

Requires separate shared-host approval before enable. No persistent sysctl
configuration, flush, kernel/service restart or production-router access.
"""
import argparse
import datetime as dt
import json
import os
import pathlib

from host_neighbors import proposed,replace,restore_allowed,snapshot
from lab_session import LabSession
from rig_cases import RIG,load_profile
from rig_runner import fingerprint,save_json,source_hashes,target_lock


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=['prepare','enable','restore'],required=True)
    for name in ['profile','out']: parser.add_argument('--'+name,required=True)
    parser.add_argument('--proof'); parser.add_argument('--proof-sha256')
    parser.add_argument('--shared-host-approved',action='store_true')
    args=parser.parse_args(); profile=load_profile(args.profile)
    if os.geteuid()!=0 or profile['role']!='scale': parser.error('root WSL host and owned scale profile required')
    if args.phase!='prepare' and (not args.shared_host_approved or not args.proof or not args.proof_sha256):
        parser.error('enable/restore require shared-host approval and pinned preceding proof')
    out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent): parser.error('external evidence directory required')
    out.mkdir(parents=True,exist_ok=False,mode=0o700)
    report=dict(schema=1,phase=args.phase,complete=False,active=False,restored=False,
        applied=False,rollbackProved=False,toolHashes=source_hashes(),journal=[],
        host='shared WSL kernel',rig='bm-scale-s500 — 127.0.0.1:2222',persistent=False)
    vm=LabSession(profile,out,report)
    def save(): save_json(out/'result.json',report)
    with target_lock(profile):
        try:
            vm.ownership(); report['before']=before=snapshot()
            if 'microsoft' not in before['kernel'].lower() or 'wsl' not in before['kernel'].lower():
                raise ValueError('this shared-host preparation is scoped to WSL')
            report['proposed']=proposed(before['limits']); save()
            if args.phase=='prepare':
                report.update(complete=True,requiresApproval=True)
            else:
                if fingerprint(args.proof)!=args.proof_sha256: raise ValueError('proof checksum mismatch')
                proof=json.loads(pathlib.Path(args.proof).read_text())
                if proof.get('sourceUnchanged') is not True:
                    raise ValueError('preceding proof source not verified')
                if proof['toolHashes']!=report['toolHashes']: raise ValueError('use the frozen controller matching the proof')
                report['proof']=dict(path=str(pathlib.Path(args.proof).resolve()),sha256=args.proof_sha256)
                if args.phase=='enable':
                    if proof.get('phase')!='prepare' or proof.get('complete') is not True or proof.get('applied') is not False:
                        raise ValueError('enable requires an unapplied preparation')
                    if any(before[key]!=proof['before'][key] for key in ['boot','kernel','netNamespace','limits']):
                        raise ValueError('host changed since preparation')
                    if report['proposed']!=proof['proposed']: raise ValueError('proposal differs')
                    restore_allowed(before,report)  # Prove an idle rollback condition before the first write.
                    replace(before['limits'],report['proposed'],report['journal'],save)
                    report.update(applied=True,active=True); save()
                    restore_allowed(snapshot(),report)
                    replace(report['proposed'],before['limits'],report['journal'],save)
                    report.update(active=False,rollbackProved=True); save()
                    replace(before['limits'],report['proposed'],report['journal'],save)
                    report.update(active=True,complete=True)
                else:
                    if proof.get('phase')!='enable' or not proof.get('journal'):
                        raise ValueError('restore requires a journaled enable attempt')
                    restore_allowed(before,proof)
                    replace(before['limits'],proof['before']['limits'],report['journal'],save)
                    report.update(applied=True,restored=True,complete=True)
            report['after']=snapshot()
        except (Exception,KeyboardInterrupt) as error:
            report['error']=f'{type(error).__name__}: {error}'
            # On a partial failure, retain the exact journal/current values.
            # Never lower or overwrite a concurrent/shared-host change blindly.
            try: report['after']=snapshot()
            except Exception as read_error: report['readError']=str(read_error)
        finally:
            report['writeAttempted']=bool(report['journal'])
            report['valuesChanged']=report.get('after',{}).get('limits')!=report.get('before',{}).get('limits')
            report['sourceUnchanged']=report['toolHashes']==source_hashes()
            report['complete']=report['complete'] and report['sourceUnchanged']
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat(); save()
    print(json.dumps({key:report.get(key) for key in ['complete','phase','active','restored','proposed','error']}))
    return 0 if report['complete'] else 1


if __name__=='__main__': raise SystemExit(main())
