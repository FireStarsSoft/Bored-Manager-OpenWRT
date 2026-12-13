#!/usr/bin/env python3
"""Explicit lab repair via unassign/pin; never converts a failed test to a pass.

Only restore changed clients to an immutable reference inventory on :2222.
No lease, state file, configuration or kernel rule is synthesized.
"""
import argparse
from collections import Counter
import json
import os
import pathlib
import subprocess
import time

from cold_boot import restored_proof, sticky_proof
from lab_session import LabSession, digest
from network_recovery import kernel_proof, reference_inventory
from rig_cases import RIG, load_profile, plan_case
from rig_runner import fingerprint, run_case, save_json, source_hashes, target_lock
from scale_state import ReferenceState


def restore_plan(before, current):
    old, new = reference_inventory(before), reference_inventory(current)
    if [(r[0],r[1]) for r in old] != [(r[0],r[1]) for r in new]:
        raise ValueError('client IP/MAC identities differ; refusing a different workload')
    identity=lambda inv: sorted(tuple(r[k] for k in ['section','device','table','pool','mac']) for r in inv['sessions'])
    if identity(before)!=identity(current):raise ValueError('WAN identities differ')
    if any(count>2 for inv in [before,current] for count in Counter(r['wan'] for r in inv['assignments']).values()):
        raise ValueError('reference capacity differs')
    return [dict(ip=a[0],mac=a[1],wan=a[2],table=a[3],fromWan=b[2]) for a,b in zip(old,new) if a[2:]!=b[2:]]


def restore_choices(plan, call, events):
    intended=[]; problems=[]
    try:
        for row in plan:
            intended.append(row)
            reply=call('unassign',dict(instance='rig_clients',mac=row['mac']))
            events.append(dict(method='unassign',mac=row['mac'],reply=reply))
            if reply.get('ok') is not True or reply.get('mac')!=row['mac']:
                raise ValueError('hold not acknowledged for '+row['mac'])
    except Exception as error:problems.append(str(error))
    finally:
        # Always attempt to release each hold intent into its original WAN,
        # including a request whose SSH acknowledgement was lost. No hold is
        # deliberately left behind just because a later request failed.
        for row in intended:
            try:
                reply=call('pin',dict(instance='rig_clients',mac=row['mac'],wan=row['wan']))
                events.append(dict(method='pin',mac=row['mac'],reply=reply))
                if (reply.get('ok') is not True or reply.get('mac')!=row['mac'] or reply.get('wan')!=row['wan']
                        or 'evicted' not in reply or reply['evicted'] is not None):
                    raise ValueError('pin did not restore the exact free seat: '+row['mac'])
            except Exception as error:problems.append(str(error))
    if problems:raise ValueError('; '.join(problems))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out','before','before-sha256','wire-clients']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args();profile=load_profile(args.profile)
    if profile['role']!='scale' or not args.maintenance or os.geteuid()!=0:parser.error('root and isolated scale maintenance only')
    source,wire,out=[pathlib.Path(p).resolve() for p in [args.before,args.wire_clients,args.out]]
    if out.is_relative_to(RIG.parent) or fingerprint(source)!=args.before_sha256 or not wire.is_file():
        parser.error('exact reference hash, existing real DHCP proof and new external output required')
    before=json.loads(source.read_text());out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,case='manual-lab-mapping-recovery',complete=False,acceptance=False,
        target=profile['name'],ssh='127.0.0.1:2222',events=[],originalTestAccepted=False,
        referenceSha256=args.before_sha256,wireSha256=fingerprint(wire),profileSha256=fingerprint(args.profile),
        toolHashes=source_hashes(),scope='manual rig recovery, not automatic rollback or recovery acceptance')
    vm=LabSession(profile,out,report);reader=ReferenceState(vm,500,1000)
    with target_lock(profile) as lock:
        try:
            vm.ownership();current=reader.read('before-manual-repair')
            report['difference']=kernel_proof(before['snapshot'],current['snapshot'],before['inventory'],current['inventory'],
                require_recreated=False,allow_remap=True)
            for key in ['config','packages','firmware','module','native','luci','networkInit','nft','publishers']:
                vm.check('original '+key,before['snapshot'][key]==current['snapshot'][key])
            saved=json.loads(vm.read('sticky-before','cat /etc/bm/state/wanbind-rig_clients.json'))
            sticky_proof(saved,current['inventory'])
            report['plan']=restore_plan(before['inventory'],current['inventory']);vm.save()
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+current['snapshot']['boot'].strip(),'console-ready')
            vm.run('backup','umask 077; mkdir '+vm.remote+' && tar -C /etc -cf '+vm.remote+'/backup.tar config bm')
            private=vm.root/'recovery'/('mapping-'+vm.stamp);private.mkdir(mode=0o700,parents=True,exist_ok=False)
            # Configuration stays in the private Linux recovery directory,
            # not among the report's command output files.
            body=subprocess.run(vm.ssh+['cat '+vm.remote+'/backup.tar'],input=b'',capture_output=True,check=True,timeout=45).stdout
            (private/'backup.tar').write_bytes(body);os.chmod(private/'backup.tar',0o600)
            report['backup']=dict(path=str(private/'backup.tar'),sha256=digest(body));vm.save()
            def call(method,body):
                label=method+'-'+body['mac'].replace(':','')
                report['nextAction']=dict(method=method,mac=body['mac']);vm.save()
                result=vm.call(label,'bm.wanbind',method,body);vm.save();return result
            restore_choices(report['plan'],call,report['events']);vm.save()
            deadline=time.monotonic()+180;attempt=0
            while True:
                try:after=reader.read('after-'+str(attempt));break
                except ValueError:
                    if time.monotonic()>=deadline:raise
                    attempt+=1;time.sleep(3)
            vm.check('manual repair did not reboot',current['snapshot']['boot']==after['snapshot']['boot'])
            proof=(restored_proof(before,after) if before['snapshot']['boot']!=after['snapshot']['boot'] else
                kernel_proof(before['snapshot'],after['snapshot'],before['inventory'],after['inventory'],require_recreated=False))
            report['proof']=proof
            report['stickyAfter']=sticky_proof(json.loads(vm.read('sticky-after','cat /etc/bm/state/wanbind-rig_clients.json')),after['inventory'])
            vm.save()
            options=dict(wan=500,lan=1000,maintenance=True,wire_clients=str(wire))
            target=out/'forwarding';plan=plan_case('forwarding',profile,options,target/'raw.json')
            result=run_case(plan,profile,target,options,lock_descriptor=lock)
            report['forwarding']=dict(complete=result['complete'],sha256=fingerprint(target/'result.json'))
            vm.check('all client TCP/UDP flows restored',result['complete']);report['complete']=True
        except (Exception,KeyboardInterrupt) as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['referenceSha256']==fingerprint(source)
                and report['wireSha256']==fingerprint(wire) and report['profileSha256']==fingerprint(args.profile))
            report['complete']=report['complete'] and report['inputsUnchanged'];vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','acceptance','originalTestAccepted','error']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
