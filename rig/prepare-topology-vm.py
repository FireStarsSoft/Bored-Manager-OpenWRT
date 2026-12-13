#!/usr/bin/env python3
"""Render private topology configs with real libuci, without changing the live VM."""
import argparse
import json
import pathlib
import runpy
import tarfile

from lab_session import LabSession, digest
from load_topology import VARIANTS, topology
from topology_recipe import recipe, verify_notices
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, source_hashes, target_lock

HELPERS=runpy.run_path(str(RIG/'check-network-reconcile-vm.py'))
PACKAGES=['network','firewall','dhcp','bm_pppoe','bm_wanbind','bm_agent']


def backup_inputs(path, expected):
    if fingerprint(path)!=expected:raise ValueError('backup checksum differs')
    result={}
    with tarfile.open(path) as archive:
        for name in PACKAGES:
            matches=[m for m in archive.getmembers() if m.name=='config/'+name]
            if len(matches)!=1 or not matches[0].isfile() or not 0<matches[0].size<2097152:
                raise ValueError('backup requires one bounded regular configuration: '+name)
            result[name]=archive.extractfile(matches[0]).read()
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','backup','backup-sha256','out']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--variant',choices=VARIANTS,required=True)
    args=parser.parse_args();profile=load_profile(args.profile)
    out,backup=pathlib.Path(args.out).resolve(),pathlib.Path(args.backup).resolve()
    if profile['role']!='upgrade' or out.is_relative_to(RIG.parent):
        parser.error('isolated upgrade VM and private evidence directory required; this tool never deploys')
    inputs=backup_inputs(backup,args.backup_sha256);plan=topology(args.variant);wanted=recipe(plan)
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    bundle,modules=HELPERS['module_bundle']()
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],ssh='127.0.0.1:2223',variant=args.variant,
        scope='real libuci in isolated config/delta/override; no live config writes or service reload',
        backupSha256=args.backup_sha256,inputHashes={n:digest(b) for n,b in inputs.items()},
        toolHashes=source_hashes(),modules=modules,profileSha256=fingerprint(args.profile))
    (out/'topology.json').write_text(json.dumps(plan,indent=2)+'\n')
    (out/'recipe.json').write_text(json.dumps(wanted,indent=2)+'\n')
    vm=LabSession(profile,out,report);created=False;before=None
    live='cat /proc/sys/kernel/random/boot_id; find /etc/config -type f -exec sha256sum {} \\; | sort; pidof netifd ubusd bm-agent bm-pppoe-pool bm-wan-bind; sha256sum /usr/lib/ucode/uci.so'
    with target_lock(profile):
        try:
            vm.ownership();board=vm.call('board','system','board')
            vm.check('upgrade VM identity',board.get('hostname')=='bm-upgrade-acceptance')
            before=vm.read('live-before',live)
            vm.run('stage','umask 077; mkdir '+vm.remote);created=True
            vm.run('directories','mkdir '+' '.join(vm.remote+'/'+n for n in ['code','config','delta','override']))
            vm.upload('code.tar',bundle)
            vm.upload('recipe.json',json.dumps(wanted).encode())
            vm.upload('probe.uc',(RIG/'topology-config-probe.uc').read_bytes())
            for name,body in inputs.items():vm.upload(name+'.input',body)
            vm.run('prepare','tar -C '+vm.remote+'/code -xf '+vm.remote+'/code.tar && '+
                ' && '.join('cp '+vm.remote+'/'+n+'.input '+vm.remote+'/config/'+n for n in PACKAGES))
            answer=vm.run('render',"ucode -R -S -L '"+vm.remote+"/code/*.uc' "+vm.remote+'/probe.uc '+vm.remote,timeout=180)
            report['render']=json.loads(answer.stdout)
            verify_notices(answer.stderr,report['render'],plan)
            vm.check('generated configuration verified',report['render'].get('complete') is True and
                report['render'].get('managementPreserved') is True and report['render'].get('expected')==plan['expected'])
            directory=out/'config';directory.mkdir(mode=0o700)
            report['candidateHashes']={}
            for name in PACKAGES:
                raw=vm.read('candidate-'+name,'cat '+vm.remote+'/config/'+name)
                (directory/name).write_bytes(raw);report['candidateHashes'][name]=digest(raw)
            report['complete']=True
        except Exception as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            try:
                if created:
                    extras=['recipe.json']+[p for n in PACKAGES for p in [n+'.input','config/'+n,'delta/'+n]]
                    vm.upload('cleanup.sh',HELPERS['cleanup_script'](vm.remote,modules,extras).encode())
                    vm.run('cleanup','sh -n '+vm.remote+'/cleanup.sh && sh '+vm.remote+'/cleanup.sh')
                if before is not None:vm.check('live VM state unchanged',before==vm.read('live-after',live))
            except Exception as error:report['cleanupError']=str(error);report['complete']=False
            report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['modules']==HELPERS['module_bundle']()[1]
                and report['profileSha256']==fingerprint(args.profile) and report['backupSha256']==fingerprint(backup))
            report['complete']=report['complete'] and report['inputsUnchanged'];vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','variant','error','cleanupError','inputsUnchanged']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
