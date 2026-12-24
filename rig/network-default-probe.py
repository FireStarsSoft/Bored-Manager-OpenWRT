#!/usr/bin/env python3
"""Diagnose firmware rule flushing without any active module workload.

Only bm-upgrade-acceptance :2223 with exactly three initial IPv4 rules is
accepted. complete means the experiment and restoration finished, not that
the firmware passed. Consult reproduced and observedAfterRestart.
"""
import argparse
import contextlib
import datetime as dt
import json
import os
import pathlib
import runpy
import time

from default_rules import fixture_script, inventory
from lab_session import LabSession, digest
from network_recovery import netifd_restarted, platform_identities
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, source_hashes, target_lock, verify_target_lock

SNAPSHOTS = dict(runpy.run_path(str(RIG/'reconnect-window.py'))['SNAPSHOTS'])
SNAPSHOTS['rules6'] = 'ip -6 rule show'
KEEP = ['boot', 'config', 'packages', 'firmware', 'module', 'luci', 'routes', 'nft', 'rules6', 'publishers']


def main(argv=None, *, lock_descriptor=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out']: parser.add_argument('--'+name,required=True)
    parser.add_argument('--rules',type=int,choices=[0,1000,2500],required=True)
    parser.add_argument('--maintenance',action='store_true');parser.add_argument('--plan',action='store_true')
    args=parser.parse_args(argv);profile=load_profile(args.profile)
    if profile['role']!='upgrade' or not args.maintenance or not args.plan and os.geteuid()!=0:
        parser.error('only the empty upgrade VM, root and explicit --maintenance; --plan is offline')
    out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent): parser.error('evidence must be external')
    out.mkdir(parents=True,exist_ok=False,mode=0o700)
    report=dict(schema=1,case='firmware-default-rule-flush',complete=False,reproduced=None,restored=False,
                target=profile['name'],ssh='127.0.0.1:2223',fixtureRuleCount=args.rules,
                toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                qualification='isolated firmware diagnostic; not a WAN, forwarding or capacity acceptance')
    vm=LabSession(profile,out,report);vm.save();prepared=False;armed=False
    def snapshot(label):
        value={key:vm.read(label+'-'+key,command).decode() for key,command in SNAPSHOTS.items()}
        save_json(out/(label+'-snapshot.json'),value);return value
    def processes(label):
        rows=json.loads(vm.run(label,'ucode -',(RIG/'network-processes.uc').read_bytes()).stdout)
        platform_identities(rows);save_json(out/(label+'.json'),rows);return rows
    def disarm():
        nonlocal armed
        vm.console('touch '+vm.remote+'/disarm','disarm');time.sleep(3)
        pid=vm.read('watchdog-pid','cat '+vm.remote+'/watchdog.pid').decode().strip()
        vm.check('watchdog PID numeric',pid.isdigit());vm.run('watchdog-exited','test ! -d /proc/'+pid)
        fired=vm.run('watchdog-fired','test -e '+vm.remote+'/fired',expected=None)
        vm.check('watchdog status readable',fired.returncode in [0,1])
        report['watchdogFired']=fired.returncode==0;report['watchdogExited']=True;armed=False
    if args.plan:
        report.update(planReady=True,state='planned; no VM contact');vm.save();print(json.dumps({'planReady':True}));return 0
    if lock_descriptor is not None: verify_target_lock(profile, lock_descriptor)
    with target_lock(profile) if lock_descriptor is None else contextlib.nullcontext():
        try:
            vm.ownership();board=vm.call('board','system','board')
            vm.check('pinned empty upgrade VM',board['hostname']==vm.hostname and board['release']['target']=='x86/64'
                     and board['release']['revision']=='r33051-f5dae5ece4' and 'QEMU' in board['model'])
            ppp=vm.call('pppoe','bm.pppoe');binding=vm.call('binding','bm.wanbind')
            vm.check('no module PPP or binding workload',ppp.get('read') is True and ppp.get('complete') is True
                     and ppp.get('pools')==[] and ppp.get('legacy')==[] and binding.get('instances')==[])
            before=snapshot('before');report['before']=before
            initial=inventory(before['rules'],0)
            vm.check('exact three-rule initial IPv4 baseline',initial['defaults']==dict(local=1,main=1,default=1))
            vm.check('test table 200 is empty',not vm.read('fixture-table','ip -4 route show table 200').strip())
            before_processes=processes('before-processes')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+before['boot'].strip(),'preflight')
            vm.run('prepare','umask 077; mkdir '+vm.remote+' && tar -C /etc -cf '+vm.remote+'/config.tar config')
            # Keep configuration bytes private rather than in captured stdout.
            import subprocess
            backup=subprocess.run(vm.ssh+['cat '+vm.remote+'/config.tar'],capture_output=True,check=True,timeout=30).stdout
            private=vm.root/'recovery'/('defaults-'+vm.stamp);private.mkdir(mode=0o700,parents=True)
            with (private/'config.tar').open('xb') as f:os.fchmod(f.fileno(),0o600);f.write(backup)
            report['privateBackup']=dict(path=str(private/'config.tar'),sha256=digest(backup))
            vm.check('configuration backup hash',vm.read('backup-hash','sha256sum '+vm.remote+'/config.tar').decode().split()[0]==digest(backup))
            vm.upload('config.sha256',before['config'].encode())
            vm.upload('fixture-body.sh',fixture_script(vm.remote,before['boot'].strip(),digest(before['config'].encode()),args.rules).encode())
            vm.upload('fixture.sh',('#!/bin/sh\nsh '+vm.remote+'/fixture-body.sh "$@" 9>'+vm.remote+'/fixture.lock\n').encode())
            vm.console('sh '+vm.remote+'/fixture.sh verify','verify');prepared=True
            watchdog=f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog.pid
i=0
while [ "$i" -lt 300 ]; do
 [ ! -f {vm.remote}/disarm ] || exit 0
 sleep 2
 i=$((i+1))
done
touch {vm.remote}/fired
sh {vm.remote}/fixture.sh cleanup
'''
            vm.upload('watchdog.sh',watchdog.encode())
            vm.run('arm','sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &');armed=True;time.sleep(1)
            vm.run('watchdog-alive','kill -0 $(cat '+vm.remote+'/watchdog.pid)')
            vm.run('inject','sh '+vm.remote+'/fixture.sh add',timeout=120)
            injected=inventory(vm.read('injected','ip -4 rule show').decode(),args.rules)
            vm.check('exact fixture installed',injected['fixtureRemaining']==args.rules and injected['defaults']==initial['defaults'])
            vm.upload('restart.sh',('sh '+vm.remote+'/fixture.sh restart\nprintf \'%s\\n\' "$?" > '+vm.remote+'/restart.exit\n').encode())
            vm.console('(sh '+vm.remote+'/restart.sh >'+vm.remote+'/restart.log 2>&1 </dev/null &)','restart')
            until=time.monotonic()+180
            for attempt in range(40):
                try:
                    current=processes('after-processes-'+str(attempt))
                    report['processProof']=netifd_restarted(before_processes,current)
                    code=vm.run('restart-code-'+str(attempt),'cat '+vm.remote+'/restart.exit',expected=None)
                    if code.returncode!=0 or code.stdout.strip()!=b'0':raise ValueError('network restart not complete')
                    break
                except (ValueError,RuntimeError,subprocess.TimeoutExpired):
                    if time.monotonic()>=until or attempt==39:raise
                    time.sleep(3)
            # Let short-lived interface setup finish before comparing routes.
            time.sleep(5)
            after=snapshot('after-restart');report['afterRestart']=after
            observed=inventory(after['rules'],args.rules);report['observedAfterRestart']=observed
            report['reproduced']=bool(observed['fixtureRemaining'] or observed['defaultMissing'] or any(observed['defaultExcess'].values()))
            vm.save()
        except (Exception,KeyboardInterrupt) as error:report['error']=type(error).__name__+': '+str(error)
        finally:
            if prepared:
                try:
                    vm.console('sh '+vm.remote+'/fixture.sh cleanup','cleanup')
                    restored=snapshot('restored')
                    vm.check('three baseline rules restored exactly',restored['rules']==before['rules'])
                    for key in KEEP:vm.check('preserved '+key,restored[key]==before[key])
                    report['restored']=True
                except (Exception,KeyboardInterrupt) as error:report['recoveryError']=type(error).__name__+': '+str(error)
            if armed:
                try:disarm()
                except (Exception,KeyboardInterrupt) as error:report['watchdogError']=type(error).__name__+': '+str(error)
            report['inputsUnchanged']=report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
            report['complete']=(report['restored'] is True and report['inputsUnchanged'] is True and report.get('watchdogExited') is True
                                and report.get('watchdogFired') is False and type(report['reproduced']) is bool
                                and not report.get('error') and not report.get('recoveryError') and not report.get('watchdogError'))
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','reproduced','restored','error','recoveryError']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
