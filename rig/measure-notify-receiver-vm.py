#!/usr/bin/env python3
"""Isolated temporary product receivers; callback-to-fold diagnostics only."""
import argparse
import json
import os
import pathlib
import runpy
import time

import host_peer as hp
from host_underlay import decode, path_no_links, read_file
from peer_profile import load_managed_profile
from rig_cases import RIG, load_profile
from rig_runner import target_lock
from notify_receiver_window import ReceiverWindow, ReceiverCapture, projected_reference, two_restarted
from notify_receiver_normal import OriginalReceiverWindow, owner_mode
from daemon_recovery import identities
from notify_measurement import runtime


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('profile','out','source-manifest-sha256','wire-clients','wire-sha256'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--peer-profile')
    parser.add_argument('--peer-profile-sha256')
    parser.add_argument('--original-peer',action='store_true')
    parser.add_argument('--mode',choices=('passive','reconnect'),default='passive')
    parser.add_argument('--section',default='r5101')
    parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args(argv)
    if not args.maintenance or os.name!='posix' or os.geteuid()!=0:parser.error('root POSIX isolated --maintenance required')
    profile=load_profile(args.profile)
    if (profile['role'],profile['host'],profile['port'])!=('scale','127.0.0.1',2222):parser.error('only bm-scale-s500127.0.0.1:2222')
    ordinary=owner_mode(args.original_peer,args.mode,args.peer_profile,args.peer_profile_sha256)
    loaded=None if ordinary else load_managed_profile(args.peer_profile,args.peer_profile_sha256,profile)
    _,wire=read_file(args.wire_clients,hp.WORKLOAD_BYTES)
    if wire['sha256']!=args.wire_sha256:parser.error('current ACK hash differs')
    # Existing recovery-script validator rejects foreign/noncanonical sections.
    from reconnect_proof import recovery_script
    recovery_script('/tmp/bm-rig-transition-1','00000000-0000-0000-0000-000000000000' if ordinary else loaded['descriptor']['guestBootId'],'0'*64,args.section)
    out=path_no_links(pathlib.Path(args.out).absolute())
    if out.exists() or out.is_relative_to(RIG.parent):parser.error('new external evidence only')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,case='temporary-product-receiver-window',complete=False,collectionComplete=False,
        acceptance=False,liveReady=False,measurementComplete=False,mode=args.mode,target='bm-scale-s500',ssh='127.0.0.1:2222',
        inputs=dict(activation=None if ordinary else loaded['pin'],profile=read_file(args.profile,1<<20)[1],wireClients=wire),recoveryPending=False,
        section=args.section,scope='all actual PPP/WANbind callback occurrences within two bounded10s windows; no global wire delivery proof')
    if ordinary:report.update(ownerMode='original-peer',ordinaryOperation=True,scope='passive callback-to-fold only; two preparation/restoration receiver restarts outside recording; no intentional WAN activity or global delivery proof')
    window=None;primary=None;original=None
    with target_lock(profile) as lease:
        try:
            window=(OriginalReceiverWindow if ordinary else ReceiverWindow)(profile,loaded,wire,RIG.parent,args.source_manifest_sha256,out,report,lease)
            window.section=args.section
            window.guard('window-before');window.vm.console('true','receiver-console-preflight',seconds=10,max_bytes=1<<20,before_send=lambda:window.guard('console-preflight-final'))
            if window.remaining()<20:raise TimeoutError('receiver runtime preflight exceeds shared deadline')
            report['installedRuntimeBefore']=runtime(window.vm,'receiver-runtime-before')
            original=window.functional('original-before',None if ordinary else loaded['baseline'])
            window.stage(original);window.prepared()
            reference=projected_reference(original,window.variant)
            window.diagnostic_state=window.functional('diagnostic-before',reference)
            report['diagnosticReceiverGenerations']=two_restarted(original['daemons'],window.diagnostic_state['daemons'])
            window.receiver_census(window.diagnostic_state)
            capture=ReceiverCapture(window,passive=args.mode=='passive')
            if args.mode=='reconnect':
                reconnect=runpy.run_path(str(RIG/'reconnect-window.py'))['main']
                code=reconnect(['--profile',args.profile,'--out',str(out/'reconnect'),'--wire-clients',args.wire_clients,
                    '--section',args.section,'--wan','500','--lan','1000','--cycles','1','--maintenance'],lock_descriptor=lease,notify_observer=capture)
                raw,pin=read_file(out/'reconnect/result.json',hp.WORKLOAD_BYTES);child=decode(raw)
                report['reconnect']=dict(pin=pin,exit=code,complete=child.get('complete') is True,restored=child.get('restored') is True)
                if code!=0 or child.get('complete') is not True:raise ValueError('existing one-cycle reconnect failed')
            else:
                notification_leg=runpy.run_path(str(RIG/'reconnect-window.py'))['notification_leg']
                with notification_leg(window.vm,capture,'receiver-passive'):pass
            after=window.functional('diagnostic-after',window.diagnostic_state)
            if identities(after['daemons'])!=identities(window.diagnostic_state['daemons']):raise ValueError('receiver/agent generation changed during capture')
            report['collectionComplete']=capture.row is not None and capture.row.get('complete') is True
        except (Exception,KeyboardInterrupt) as error:
            primary=error;report['error']=type(error).__name__+': '+str(error)
        finally:
            if window is not None:
                try:window.close(original)
                except (Exception,KeyboardInterrupt) as error:
                    report['cleanupError']=type(error).__name__+': '+str(error)
                    if primary is None:primary=error
                    else:primary.add_note('receiver cleanup: '+str(error))
                try:
                    window.guard('window-final');window.artifact_budget()
                    if window.remaining(True)<20:raise TimeoutError('receiver closing runtime exceeds shared deadline')
                    report['installedRuntimeAfter']=runtime(window.vm,'receiver-runtime-after')
                    if report.get('installedRuntimeBefore')!=report['installedRuntimeAfter']:raise ValueError('installed runtime bytes changed')
                    report['sourceInputsUnchanged']=True
                    if time.monotonic()>=window.deadline:raise TimeoutError('receiver final closing deadline')
                except (Exception,KeyboardInterrupt) as error:
                    report['closingError']=type(error).__name__+': '+str(error)
                    if primary is None:primary=error
                    else:primary.add_note('receiver closing: '+str(error))
            report['complete']=(report['collectionComplete'] and report.get('originalWorkloadRestored') is True
                and report.get('sourceInputsUnchanged') is True and not report.get('recoveryPending')
                and not any(report.get(k) for k in ('error','cleanupError','cleanupErrors','closingError')))
            try:
                intended_complete=report['complete']
                report['complete']=False
                report['publicationClosed']=False
                window.save() if window is not None else hp.save_report(out/'result.json',report)
                if window is not None:window.guard('publication-final')
                if window is not None and time.monotonic()>=window.deadline:raise TimeoutError('receiver publication exceeded outer deadline')
                report['complete']=intended_complete
                report['publicationClosed']=True
                window.save() if window is not None else hp.save_report(out/'result.json',report)
                if window is not None:window.guard('publication-closed-final')
                if window is not None and time.monotonic()>=window.deadline:raise TimeoutError('receiver closed publication exceeded outer deadline')
            except (Exception,KeyboardInterrupt) as error:
                report.update(complete=False,publicationClosed=False,publicationError=type(error).__name__+': '+str(error))
                if primary is None:primary=error
                else:primary.add_note('receiver publication: '+str(error))
                report.setdefault('error',type(primary).__name__+': '+str(primary))
                try:
                    # A candidate whose closing fence failed must not remain at
                    # the ordinary CLOSED result path if failed republish fails.
                    if (out/'result.json').exists():
                        os.replace(out/'result.json',out/'unclosed-result.json')
                        report['publicationRetainedUnclosed']='unclosed-result.json'
                    window.save() if window is not None else hp.save_report(out/'result.json',report)
                except (Exception,KeyboardInterrupt) as publication:
                    report['publicationRecoveryError']=type(publication).__name__+': '+str(publication)
                    primary.add_note('receiver failed-verdict publication: '+str(publication))
            if primary is not None:report.setdefault('error',type(primary).__name__+': '+str(primary))
    print(json.dumps({k:report.get(k) for k in ('complete','collectionComplete','originalWorkloadRestored','recoveryPending','error','cleanupError','cleanupErrors','closingError','publicationError','publicationClosed','publicationRetainedUnclosed','publicationRecoveryError')}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
