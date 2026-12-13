#!/usr/bin/env python3
"""Compare pinned ucode subnet readers in a private VM process, without deployment."""
import argparse
import json
import math
import pathlib
import statistics

from lab_session import LabSession
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, source_hashes, target_lock

CANDIDATE = RIG.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/model/wans_net.uc'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','baseline','baseline-sha256','out']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--lan',type=int,default=1000)
    parser.add_argument('--rounds',type=int,default=3)
    args=parser.parse_args();profile=load_profile(args.profile)
    baseline,out=pathlib.Path(args.baseline).resolve(),pathlib.Path(args.out).resolve()
    if (profile['role'] not in ['scale','upgrade'] or out.is_relative_to(RIG.parent)
        or fingerprint(baseline)!=args.baseline_sha256 or not 1<=args.lan<=1001 or not 3<=args.rounds<=10):
        parser.error('identified lab VM, pinned baseline, external output and bounded counts required')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],
        ssh=f'{profile["host"]}:{profile["port"]}',toolHashes=source_hashes(),
        baselineSha256=fingerprint(baseline),candidateSha256=fingerprint(CANDIDATE),profileSha256=fingerprint(args.profile),
        scope='pure subnet model comparison in private process; not live daemon or router pass-budget acceptance')
    vm=LabSession(profile,out,report);created=False;before=None
    state='cat /proc/sys/kernel/random/boot_id; find /etc/config -type f -exec sha256sum {} \\; | sort; pidof netifd ubusd bm-agent bm-pppoe-pool bm-wan-bind; sha256sum /usr/bin/ucode'
    with target_lock(profile):
        try:
            vm.ownership();board=vm.call('board','system','board')
            vm.check('expected VM',board.get('hostname')==vm.hostname and board.get('release',{}).get('target')=='x86/64')
            report['board']=board;before=vm.read('before',state)
            vm.run('stage','umask 077; mkdir '+vm.remote);created=True
            vm.upload('original.uc',baseline.read_bytes());vm.upload('candidate.uc',CANDIDATE.read_bytes())
            probe=(RIG/'subnet-benchmark.uc').read_text().replace('BASELINE_MODULE',vm.remote+'/original.uc').replace('CANDIDATE_MODULE',vm.remote+'/candidate.uc')
            vm.upload('probe.uc',probe.encode())
            result=vm.run('benchmark','ucode -R -S '+vm.remote+'/probe.uc '+str(args.lan)+' '+str(args.rounds),timeout=180)
            vm.check('no runtime errors',not result.stderr)
            measured=json.loads(result.stdout)
            vm.check('all batches accounted for',measured.get('complete') is True and measured.get('rounds')==args.rounds
                and measured.get('lan')==args.lan and len(measured.get('rows',[]))==2*args.rounds)
            for row in measured['rows']:
                vm.check('valid monotonic batch',type(row.get('ms')) in [int,float] and math.isfinite(row['ms']) and row['ms']>=0
                    and row.get('calls')==args.lan*20 and row.get('accepted')==args.lan*20)
            report['measurement']=measured
            report['summary']={name:dict(samples=len(rows),medianMs=statistics.median(rows),maxMs=max(rows))
                for name in ['original','prepared'] if (rows:=[r['ms'] for r in measured['rows'] if r['backend']==name])}
            vm.check('both backends measured',len(report['summary'])==2)
            report['complete']=True
        except Exception as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            try:
                if created:vm.run('cleanup','rm -f '+vm.remote+'/original.uc '+vm.remote+'/candidate.uc '+vm.remote+'/probe.uc && rmdir '+vm.remote)
                if before is not None:vm.check('live boot configuration services and runtime unchanged',before==vm.read('after',state))
            except Exception as error:report['cleanupError']=str(error);report['complete']=False
            report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['baselineSha256']==fingerprint(baseline)
                and report['candidateSha256']==fingerprint(CANDIDATE) and report['profileSha256']==fingerprint(args.profile))
            report['complete']=report['complete'] and report['inputsUnchanged'];vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','error','cleanupError','summary']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
