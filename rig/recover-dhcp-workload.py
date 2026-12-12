#!/usr/bin/env python3
"""Restore the original synthetic DHCP identities after a failed lab recovery.

Preparation only, never acceptance credit. Refuses foreign leases, changed
configuration, missing historical proof or a target other than bm-scale-s500.
One explicit reboot clears volatile leases; lease files are never fabricated.
"""
import argparse
import ipaddress
import json
import os
import pathlib
import re
import runpy
import subprocess
import sys
import time

from dhcp_boot import before_boot_clients, cached_boot_clients
from dhcp_wire import active_leases, verified_clients
from lab_session import LabSession
from cold_boot import restored_proof
from rig_cases import RIG,load_profile,plan_case
from rig_runner import execute,fingerprint,run_case,save_json,source_hashes,target_lock
from scale_state import ReferenceState,PendingWorkload

RENEW=runpy.run_path(str(RIG/'dhcp-boot-vm.py'))['main']


def validate_failure(failed, current, reference_sha, reacquire):
    if reacquire:
        if (failed.get('complete') is not False or failed.get('acceptance') is not False
                or failed.get('target') != 'bm-scale-s500' or failed.get('ssh') != '127.0.0.1:2222'
                or failed.get('inputsUnchanged') is not True
                or failed.get('baseline', {}).get('sha256') != reference_sha
                or failed.get('error') != 'ValueError: client identities changed'
                or not isinstance(current, dict) or current.get('complete') is not True
                or current.get('requested') != 1000 or current.get('acknowledged') != 1000
                or current.get('ssh') != '127.0.0.1:2222'):
            raise ValueError('host recovery requires the failed reference comparison and complete current acquisition')
    elif (current is not None or failed.get('complete') is not False
            or failed.get('requested') != 1000 or failed.get('ssh') != '127.0.0.1:2222'):
        raise ValueError('expected retained failed 1000-client acquisition')


def require_absent_clients(root):
    directory = root/'work/transport-clients'
    if directory.is_symlink() or (directory.exists() and (not directory.is_dir() or any(directory.iterdir()))):
        raise ValueError('host reacquisition requires absent client ownership records')
    namespaces = subprocess.check_output(['ip', 'netns', 'list'], text=True).splitlines()
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show']))
    if (any(line.split()[0].startswith('bmr-') for line in namespaces if line.split())
            or any(re.match(r'bmr-(?:s5|t\d+[cv])', row['ifname']) for row in links)):
        raise ValueError('host reacquisition refuses surviving client namespaces or veths')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out','historical','historical-sha256','failed','failed-sha256','reference','reference-sha256']:
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--reacquire-after-host-restart',action='store_true')
    parser.add_argument('--current-wire')
    parser.add_argument('--current-wire-sha256')
    parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args();profile=load_profile(args.profile)
    if not args.maintenance or os.geteuid()!=0 or profile['role']!='scale':parser.error('root and maintenance on isolated scale VM only')
    if bool(args.current_wire) != bool(args.current_wire_sha256) or bool(args.current_wire) != args.reacquire_after_host_restart:
        parser.error('host reacquisition requires --current-wire and its pinned SHA-256 together')
    inputs={getattr(args,key):getattr(args,key+'_sha256') for key in ['historical','failed','reference']}
    if args.current_wire:inputs[args.current_wire]=args.current_wire_sha256
    if any(fingerprint(p)!=sha for p,sha in inputs.items()):parser.error('an input hash differs')
    old=json.loads(pathlib.Path(args.historical).read_text());failed=json.loads(pathlib.Path(args.failed).read_text())
    reference=json.loads(pathlib.Path(args.reference).read_text());out=pathlib.Path(args.out).resolve()
    current=json.loads(pathlib.Path(args.current_wire).read_text()) if args.current_wire else None
    if out.is_relative_to(RIG.parent):parser.error('private evidence directory required')
    try:validate_failure(failed,current,args.reference_sha256,args.reacquire_after_host_restart)
    except ValueError as error:parser.error(str(error))
    out.mkdir(mode=0o700,exist_ok=False,parents=True)
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],ssh='127.0.0.1:2222',
        inputs=inputs,toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),rebootRequested=False,
        mode='cached-discover' if args.reacquire_after_host_restart else 'renew',
        scope='explicit preparation reset of failed synthetic acquisition; original failures remain unchanged')
    vm=LabSession(profile,out,report);reader=ReferenceState(vm,500,1000)
    with target_lock(profile) as lock:
        try:
            vm.ownership();board=vm.call('board','system','board')
            vm.check('owned VM hostname',board.get('hostname')==vm.hostname)
            boot=vm.read('boot-before','cat /proc/sys/kernel/random/boot_id').decode().strip()
            vm.check('acquisition belongs to current boot',boot==(current if current is not None else failed).get('guestBootId'))
            config=vm.read('config-before',r'find /etc/config -type f -exec sha256sum {} \; | sort').decode()
            vm.check('failed boundary configuration already restored',config==reference['snapshot']['config'])
            now=int(vm.read('time-before','date +%s'))
            validator=cached_boot_clients if args.reacquire_after_host_restart else before_boot_clients
            lan=ipaddress.ip_interface('10.10.0.1/21')
            clients,_=validator(old,lan,boot,now,config,1000)
            leases=vm.read('leases-before','cat /tmp/dhcp.leases').decode()
            if args.reacquire_after_host_restart:
                require_absent_clients(vm.root)
                verified_clients(current,lan,boot,1000,active_leases(leases,now))
            macs={one['mac'] for one in clients}
            if any(len(line.split())<3 or line.split()[1].lower() not in macs for line in leases.splitlines()):
                raise ValueError('foreign DHCP lease; refuse reset')
            # Retain actual failed kernel and lease state before any reset.
            for name,command in [('rules','ip -4 rule show'),('routes','ip -4 route show table all'),('log','logread -l 2000')]:
                vm.read('failed-'+name,command)
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+boot,'console-ready')
            report['rebootRequested']=True;vm.save()
            vm.console('sync; reboot','preparation-reboot')
            deadline=time.monotonic()+600;attempt=0
            while time.monotonic()<deadline:
                try:
                    new_boot=vm.run('boot-wait-'+str(attempt),'cat /proc/sys/kernel/random/boot_id',timeout=15,expected=None).stdout.decode().strip()
                    raw=vm.run('wans-wait-'+str(attempt),'ubus -t 10 call bm.pppoe info {}',timeout=15,expected=None)
                    info=json.loads(raw.stdout) if raw.returncode==0 else {}
                    pools=info.get('pools',[])
                    if (new_boot and new_boot!=boot and info.get('read') is True and info.get('complete') is True
                            and len(pools)==1 and pools[0].get('id')=='rig500' and pools[0].get('up')==500):break
                except (ValueError,subprocess.TimeoutExpired):pass
                attempt+=1;time.sleep(3)
            else:raise ValueError('500 WAN did not recover within 600 seconds')
            renewed=out/('reacquired.json' if args.reacquire_after_host_restart else 'renewed.json')
            if args.reacquire_after_host_restart:
                require_absent_clients(vm.root)
                exit_code=execute([sys.executable,str(RIG/'dhcp-wire-vm.py'),
                    '--identity',profile['identity'],'--known-hosts',profile['knownHosts'],
                    '--cached-addresses',args.historical,'--cached-addresses-sha256',args.historical_sha256,
                    '--clients','1000','--output',str(renewed)],out/'acquisition.stdout',out/'acquisition.stderr',
                    3300,'maintenance','scale')
            else:
                exit_code=RENEW(['--profile',args.profile,'--input',args.historical,'--input-sha256',args.historical_sha256,
                    '--output',str(renewed),'--phase','renew','--clients','1000','--maintenance'],lock_descriptor=lock)
            report['dhcp']=dict(path=str(renewed),sha256=fingerprint(renewed) if renewed.exists() else None,complete=exit_code==0)
            vm.check('old client addresses restored with real ACKs',exit_code==0)
            deadline=time.monotonic()+180;attempt=0
            while True:
                try:after=reader.read('after-'+str(attempt));break
                except (ValueError,PendingWorkload):
                    if time.monotonic()>deadline:raise
                    attempt+=1;time.sleep(3)
            for key,value in reference['snapshot'].items():
                if key not in ['boot','pids','rules','routes','links','vlans']:
                    vm.check('preserved '+key,after['snapshot'][key]==value)
            proof=restored_proof(reference,after)
            report['kernelProof']=proof;save_json(out/'kernel-proof.json',proof)
            options=dict(wan=500,lan=1000,maintenance=True,wire_clients=str(renewed));child=out/'forwarding'
            got=run_case(plan_case('forwarding',profile,options,child/'raw.json'),profile,child,options,lock_descriptor=lock)
            report['forwarding']=dict(complete=got['complete'],sha256=fingerprint(child/'result.json'))
            report['complete']=got['complete']
        except (Exception,KeyboardInterrupt) as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            report['inputsUnchanged']=all(fingerprint(p)==sha for p,sha in inputs.items()) and report['toolHashes']==source_hashes()
            report['inputsUnchanged']=report['inputsUnchanged'] and fingerprint(args.profile)==report['profileSha256']
            report['complete']=report['complete'] and report['inputsUnchanged'];vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','acceptance','rebootRequested','error']}));return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
