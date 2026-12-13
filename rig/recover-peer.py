#!/usr/bin/env python3
"""Restore exact host-peer objects after failed topology; never qualify a guest boot."""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import time

from recover_peer import (FLAGS,Recovery,controller_source,original_modules,sha,
    recovery_flags,safe_publish,dispose_under_lease,wait_watchdog_ack,publish_watchdog_failure)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('profile','activation','activation-sha256','failed-topology','failed-topology-sha256',
            'controller-manifest','controller-manifest-sha256','out'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--watchdog',action='store_true')
    parser.add_argument('--maintenance',action='store_true')
    for name in ('descriptor','descriptor-sha256'):parser.add_argument('--'+name)
    for name in ('controller-pid','controller-start'):parser.add_argument('--'+name,type=int)
    arguments=list(sys.argv[1:] if argv is None else argv);args=parser.parse_args(arguments)
    if not args.maintenance:parser.error('explicit --maintenance required for recovery mutation')
    if os.name!='posix' or os.geteuid()!=0:parser.error('POSIX root and isolated owned scale rig required')
    rig,manifest=controller_source(args.controller_manifest,args.controller_manifest_sha256)
    h,p=original_modules(rig,manifest)
    from rig_cases import load_profile
    from rig_runner import target_lock,verify_target_lock
    profile=load_profile(args.profile);h.scale_profile(profile)
    loaded=p.load_rollback_profile(args.activation,args.activation_sha256,profile)
    failed,failed_pin=h.pinned_json(args.failed_topology,args.failed_topology_sha256)
    here=pathlib.Path(__file__).resolve().parent
    tools={name:dict(path=str(here/name),sha256=sha(here/name)) for name in ('recover-peer.py','recover_peer.py')}
    owner=Recovery(h,p,profile,loaded,failed,failed_pin,args.controller_manifest,args.controller_manifest_sha256,tools)
    out=h.path_no_links(args.out)
    if out.is_relative_to(h.RIG.parent) or out.is_relative_to(here.parent):parser.error('new private evidence outside both controller sources required')
    if args.watchdog:
        if not all((args.descriptor,args.descriptor_sha256,args.controller_pid,args.controller_start)):
            parser.error('independent recovery watchdog requires exact descriptor/controller')
        descriptor,pin=h.pinned_json(args.descriptor,args.descriptor_sha256)
        report=h.decode(h.read_file(descriptor['journalPath'])[0]);owner.attach(descriptor,pin,report)
        if (report.get('controller')!=dict(pid=args.controller_pid,start=args.controller_start)
                or owner.seal.get('controller')!=report.get('controller')):
            raise ValueError('watchdog controller differs from sealed recovery controller')
        owner.check_inputs(report)
        # Original watchdog obtains the target lease. The restore factory adds
        # strict recovery-only/source checks; no normal/workload path is invoked.
        class LeaseFactory:
            lease=None
            def __call__(self,*values):return owner.factory(self.lease)(*values)
        factory=LeaseFactory()
        import contextlib
        @contextlib.contextmanager
        def lock(profile):
            with target_lock(profile) as lease:
                factory.lease=lease;owner.check(h.decode(h.read_file(owner.journal)[0]),lease)
                yield lease
        try:
            result=h.watchdog(profile,loaded['report']['inputs']['profile'],descriptor,pin,args.controller_pid,args.controller_start,
                lock=lock,factory=factory)
        except BaseException as error:
            # Startup/final publication may overlap the parent's final save.
            # Record the worker error separately; never overwrite its verdict.
            publish_watchdog_failure(owner,error)
            return 1
        return 0 if result['complete'] else 1 # original result is host guard disposition only
    if any((args.descriptor,args.descriptor_sha256,args.controller_pid,args.controller_start)):
        parser.error('watchdog arguments are not controller overrides')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(**FLAGS,recoveryCase='failed-topology-host-recovery',hostRestoreComplete=False,recoveryPending=True)
    guard=trial=reader=None;began=time.monotonic()
    try:
        with target_lock(profile) as lease:
            try:
                verify_target_lock(profile,lease)
                vm=h.BoundedConsole(profile,out,report)
                old=owner.preflight(vm,lease)
                descriptor,report=owner.stage(out,lease,old)
                def save():
                    recovery_flags(report);report['recoveryPending']=True;h.save_report(out/'result.json',report)
                guard=h.WatchdogChild(loaded['report']['inputs']['profile'],report['descriptor'],descriptor['private'])
                child_argv=[sys.executable,'-B',str(here/'recover-peer.py'),*arguments,'--watchdog',
                    '--descriptor',report['descriptor']['path'],'--descriptor-sha256',report['descriptor']['sha256'],
                    '--controller-pid',str(os.getpid()),'--controller-start',str(h.process_start(os.getpid()))]
                if child_argv.count('--watchdog')!=1:raise ValueError('ambiguous watchdog argument chain')
                guard.child=subprocess.Popen(child_argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    start_new_session=True,close_fds=True,env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LANG='C',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1'))
                wait_watchdog_ack(h,guard,report['descriptor'],dict(pid=os.getpid(),startTime=h.process_start(os.getpid())),report)
                report['watchdogArmed']=True;save()
                reader=h.ReadCommands(out,seconds=h.MAX_SECONDS)
                trial=owner.factory(lease)(profile,descriptor,report,reader,save)
                owner.check(report,lease);trial.restore();trial.guard()
                report['hostRestoreComplete']=report.get('originalFileRestored') is True and report.get('originalServerReady') is True
                if not report['hostRestoreComplete']:raise ValueError('exact original host restoration incomplete')
            except BaseException as error:
                report.setdefault('error',type(error).__name__+': '+str(error));report['hostRestoreComplete']=False
            finally:
                dispose_under_lease(h,report,trial,reader,guard,lambda:owner.closing_check(report,lease))
                trial=reader=None;safe_publish(h,out/'result.json',report)
    except BaseException as error:
        report.setdefault('error',type(error).__name__+': '+str(error));report['hostRestoreComplete']=False;report['recoveryPending']=True
    finally:
        report.update(FLAGS);report.update(state='recovery-closed',elapsedSeconds=time.monotonic()-began,finishedAtNs=time.time_ns())
        safe_publish(h,out/'result.json',report)
    print(json.dumps({key:report.get(key) for key in ('hostRestoreComplete','recoveryOnly','complete','workloadVerified','error','cleanupErrors','saveErrors')}))
    return 0 if report['hostRestoreComplete'] and not report.get('error') and not report.get('cleanupErrors') and not report.get('saveErrors') else 1


if __name__=='__main__':raise SystemExit(main())
