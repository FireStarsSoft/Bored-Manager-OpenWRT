#!/usr/bin/env python3
"""Profile read-only ucode context phases on a prepared scale VM; never a pass gate."""
import argparse
import json
import math
import pathlib
import statistics

from context_profile import instrument, probe, topology_inputs
from lab_session import LabSession, digest
from network_recovery import kernel_proof
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, source_hashes, target_lock
from scale_state import ReferenceState
from topology_state import TopologyState
from scale_state import SNAPSHOTS

SOURCE='packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/pass.uc'
INSTALLED='/usr/share/ucode/bm/wanbind/ctl/pass.uc'


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--wan',type=int,required=True);parser.add_argument('--lan',type=int,required=True)
    parser.add_argument('--samples',type=int,default=20);parser.add_argument('--runs',type=int,default=3)
    parser.add_argument('--maintenance',action='store_true')
    parser.add_argument('--topology');parser.add_argument('--wire-directory')
    args=parser.parse_args(argv);profile=load_profile(args.profile)
    if bool(args.topology)!=bool(args.wire_directory):parser.error('topology and wire-directory are required together')
    if profile['role']!='scale' or not args.maintenance:parser.error('isolated scale VM with explicit diagnostic window required')
    if not 1<=args.samples<=100 or not 1<=args.runs<=3 or not 1<=args.wan<=500 or not 1<=args.lan<=1000:
        parser.error('WAN1..500, LAN1..1000, samples1..100, runs1..3')
    topology=topology_inputs(args.topology,args.wire_directory) if args.topology else None
    if topology is not None and (args.wan!=topology[0]['expected']['wan'] or args.lan!=topology[0]['expected']['lan']):
        parser.error('context topology mode requires its full WAN and managed-client counts')
    out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent):parser.error('external evidence directory required')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    original=(RIG.parent/SOURCE).read_text();profiled=instrument(original)
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],ssh='127.0.0.1:2222',
        scope='private read-only context copy; includes instrumentation overhead; not live daemon or full pass acceptance',
        toolHashes=source_hashes(),sourceSha256=fingerprint(RIG.parent/SOURCE),profileSha256=fingerprint(args.profile),
        requested=dict(wan=args.wan,lan=args.lan,samples=args.samples,runs=args.runs),samples=[])
    vm=LabSession(profile,out,report)
    reference=ReferenceState(vm,args.wan,args.lan)
    reader=reference if topology is None else TopologyState(vm,topology[0],topology[1])
    leases=args.lan if topology is None else topology[0]['expected']['dhcp']
    if topology is not None:report.update(topology=topology[0],topologyInputs=topology[2],expectedContextLeases=leases,
        managedClients=topology[0]['expected']['lan'],staticClients=topology[0]['expected']['static'])
    created=False;before=None;stable=None;processes=None
    with target_lock(profile):
        try:
            vm.ownership();before=reader.read('before')
            if topology is not None:
                stable={k:vm.read('before-'+k,SNAPSHOTS[k]) for k in
                    ['config','packages','firmware','module','native','luci','networkInit']}
                processes=dict(daemon=reference.processes('before-daemons',False),platform=reference.processes('before-platform',True))
                report['topologyBefore']=dict(boot=before['boot'],kernel=before['kernel'],clients=before['clients'])
            installed=vm.read('installed-source','cat '+INSTALLED)
            report['installedSourceSha256']=digest(installed)
            vm.check('installed source matches candidate after newline normalization',installed.decode().replace('\r\n','\n')==original)
            vm.run('stage','umask 077; mkdir '+vm.remote);created=True
            vm.upload('context.uc',profiled.encode());vm.upload('probe.uc',probe(vm.remote,args.samples,leases).encode())
            for index in range(args.runs):
                raw=vm.run('profile-'+str(index+1),'ucode -R -S '+vm.remote+'/probe.uc',timeout=240)
                row=json.loads(raw.stdout)
                if row.get('complete') is not True or len(row.get('samples',[]))!=args.samples:raise ValueError('incomplete context profile')
                report['samples'].append(row);vm.save()
            phases={}
            for run in report['samples']:
                for sample in run['samples']:
                    for phase in sample['phases']:phases.setdefault(phase['phase'],[]).append(phase)
            report['phaseSummary']={name:dict(samples=len(rows),medianMs=statistics.median(r['ms'] for r in rows),
                p95Ms=sorted(r['ms'] for r in rows)[math.ceil(.95*len(rows))-1],maxMs=max(r['ms'] for r in rows),
                userTicks=sum(r['userTicks'] for r in rows),systemTicks=sum(r['systemTicks'] for r in rows)) for name,rows in phases.items()}
            report['complete']=True
        except Exception as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            try:
                if created:vm.run('cleanup','rm -f '+vm.remote+'/context.uc '+vm.remote+'/probe.uc && rmdir '+vm.remote)
                if before is not None:
                    after=reader.read('after')
                    if topology is None:
                        for key in ['boot','config','packages','firmware','module','native','luci','networkInit','nft','publishers','pids']:
                            vm.check('unchanged '+key,before['snapshot'][key]==after['snapshot'][key])
                        report['kernelProof']=kernel_proof(before['snapshot'],after['snapshot'],before['inventory'],after['inventory'],require_recreated=False)
                    else:
                        for key in ['boot','clients','kernel','state']:
                            vm.check('unchanged topology '+key,before[key]==after[key])
                        for key,body in stable.items():vm.check('unchanged '+key,vm.read('after-'+key,SNAPSHOTS[key])==body)
                        from daemon_recovery import identities
                        from network_recovery import platform_identities
                        vm.check('unchanged daemon identities',identities(processes['daemon'])==identities(reference.processes('after-daemons',False)))
                        vm.check('unchanged platform identities',platform_identities(processes['platform'])==platform_identities(reference.processes('after-platform',True)))
                        report['kernelProof']=dict(complete=True,before=before['kernel'],after=after['kernel'],unchanged=True)
            except Exception as error:report['cleanupError']=str(error);report['complete']=False
            report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['sourceSha256']==fingerprint(RIG.parent/SOURCE)
                and report['profileSha256']==fingerprint(args.profile))
            if topology is not None:
                try:report['inputsUnchanged']=report['inputsUnchanged'] and topology_inputs(args.topology,args.wire_directory)[2]==topology[2]
                except (OSError,ValueError):report['inputsUnchanged']=False
            report['complete']=report['complete'] and report['inputsUnchanged'];vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','acceptance','error','cleanupError']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
