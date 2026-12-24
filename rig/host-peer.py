#!/usr/bin/env python3
"""Pinned scale host peer trial: offline plan, read-only prepare, original→candidate→original.

Server readiness is not mapping, forwarding, cold or production acceptance.
Default changes only libpppoe.so; --unit-cache-500 changes only the fixed rig config.
Both stop only a proved peer pidfd.
Unknown startup/replacement state is preserved as recovery-pending.
"""
import argparse
import contextlib
import datetime as dt
import json
import os
import pathlib
import sys
import time

from host_peer import (MAX_FILE,MAX_MODULE,MAX_IMAGE,MAX_EVENTS,MAX_SECONDS,STOP_SECONDS,
    START_SECONDS,WATCH_SECONDS,ReadCommands,BoundedConsole,Trial,WatchdogChild,
    decode,path_no_links,pinned_json,read_file,verify_input_pin,save_report,scale_profile,source_pins,
    validate_build,recovery_inputs,prepare_report,stage_trial,watchdog,FunctionalWorkload,workload_inputs,
    pinned_workload_json,SharedHostReads,ColdFunctionalWorkload,COLD_SECONDS,COLD_WATCH_SECONDS,COLD_RECOVERY_RESERVE)
from host_peer import MAX_CONFIG,MODULE_TRIAL,CONFIG_TRIAL,trial_mode,trial_case,unit_cache_config
from rig_cases import RIG,load_profile
from rig_runner import target_lock,verify_target_lock
from mapping_policy import strict_context,validate_context,validate_witness,kernel_transition


def main(argv=None, lock_descriptor=None, *, owned_topology=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=['plan','prepare','trial','activate','rollback','watchdog','qualify-current','qualify-original'],required=True)
    parser.add_argument('--profile',required=True)
    for name in ('build-proof','build-sha256','out','manual-recovery','manual-sha256',
            'baseline-forwarding','forwarding-sha256','cold-proof','cold-sha256',
            'prepare-proof','prepare-sha256','descriptor','descriptor-sha256'):
        parser.add_argument('--'+name)
    parser.add_argument('--controller-pid',type=int);parser.add_argument('--controller-start',type=int)
    parser.add_argument('--verify-workload',action='store_true')
    parser.add_argument('--mapping-policy',choices=('strict','configured'),default='strict',
        help='explicit configured allocation only across controlled outages; ready traffic phases remain fixed')
    parser.add_argument('--unit-cache-500',action='store_true',help='fixed config trial; original PPPoE module remains unchanged')
    parser.add_argument('--unit-cache-config');parser.add_argument('--unit-cache-config-sha256')
    parser.add_argument('--qualification-proof');parser.add_argument('--qualification-sha256')
    parser.add_argument('--peer-profile');parser.add_argument('--peer-profile-sha256')
    parser.add_argument('--current-owned-rollback');parser.add_argument('--current-owned-rollback-sha256')
    parser.add_argument('--current-original-readiness',action='store_true',
        help='prepare only: fresh original-peer boot witness; full activation workload remains mandatory')
    for name in ('owned-reboot-emergency','owned-reboot-emergency-sha256',
            'owned-reboot-recovery','owned-reboot-recovery-sha256'):parser.add_argument('--'+name,action='append')
    parser.add_argument('--cold-cycles',type=int,default=0,help='opt-in1..3 continuous cold boots on the same trial peer; requires --verify-workload')
    for name in ('before','before-sha256','wire-clients','wire-sha256'):parser.add_argument('--'+name)
    parser.add_argument('--current-request');parser.add_argument('--current-request-sha256')
    args = parser.parse_args(argv)
    if args.current_original_readiness and (args.phase!='prepare' or not args.unit_cache_500
            or args.mapping_policy!='strict' or args.current_owned_rollback or args.current_owned_rollback_sha256
            or args.cold_cycles or args.verify_workload or any((args.owned_reboot_emergency,args.owned_reboot_recovery))):
        parser.error('current original readiness is strict original config prepare only; no rollback/cold/functional claim')
    if args.phase in ('qualify-current','qualify-original'):
        from host_peer import qualify_current,qualify_original
        if owned_topology is not None:parser.error('current qualification cannot borrow a topology continuation')
        return (qualify_original if args.phase=='qualify-original' else qualify_current)(args,lock_descriptor)
    if args.current_request or args.current_request_sha256:parser.error('current request is qualify-current only')
    if args.mapping_policy=='configured' and (args.phase=='watchdog'
            or args.phase!='prepare' and not args.verify_workload):
        parser.error('configured mapping policy requires full functional scope or read-only preparation')
    if owned_topology is not None:
        from topology_owned_boot import TopologyOwnedBoot
        if (type(owned_topology) is not TopologyOwnedBoot or args.phase!='rollback' or lock_descriptor is None
                or any((args.owned_reboot_emergency,args.owned_reboot_recovery))):
            parser.error('same-process qualified topology owner is rollback only with its existing lease')
    managed=args.phase in ('activate','rollback')
    if managed and (not args.unit_cache_500 or not args.verify_workload or args.cold_cycles):
        parser.error('managed activate/rollback requires --unit-cache-500 --verify-workload without cold composition')
    if bool(args.qualification_proof)!=bool(args.qualification_sha256) or bool(args.peer_profile)!=bool(args.peer_profile_sha256):
        parser.error('managed proof path and SHA256 must be paired')
    if args.phase=='activate' and not args.qualification_proof:
        parser.error('activation requires the CLOSED successful three-cold config qualification')
    if args.phase=='rollback' and not args.peer_profile:
        parser.error('rollback requires an immutable CLOSED managed activation pin')
    if args.peer_profile and args.phase!='rollback':parser.error('activation pin is only an explicit rollback input')
    if bool(args.current_owned_rollback)!=bool(args.current_owned_rollback_sha256) or (args.current_owned_rollback and args.phase!='prepare'):
        parser.error('paired current owned rollback pin is only a fresh prepare input')
    reboot_args=(args.owned_reboot_emergency,args.owned_reboot_emergency_sha256,
        args.owned_reboot_recovery,args.owned_reboot_recovery_sha256)
    if any(reboot_args) and (not all(reboot_args) or args.phase!='rollback'
            or len({len(rows) for rows in reboot_args})!=1 or not 1<=len(reboot_args[0])<=3):
        parser.error('owned reboot requires both pinned closed emergency/recovery reports, only for rollback')
    if args.qualification_proof and args.phase not in ('plan','activate'):
        parser.error('qualification is only a managed plan/activation input')
    mode=CONFIG_TRIAL if args.unit_cache_500 else MODULE_TRIAL
    if not args.unit_cache_500 and (args.unit_cache_config or args.unit_cache_config_sha256):
        parser.error('pinned config input requires --unit-cache-500')
    if args.cold_cycles and (not 1<=args.cold_cycles<=3 or not args.verify_workload or args.phase not in ('plan','trial')):
        parser.error('--cold-cycles1..3 requires the functional plan/trial')
    if args.phase != 'plan' and (sys.platform != 'linux' or os.geteuid() != 0):
        parser.error('owned WSL Linux root required for preparation/trial/watchdog')
    profile_body,profile_pin = read_file(args.profile,1024**2)
    decode(profile_body);profile = load_profile(profile_pin['path']);scale_profile(profile)
    if lock_descriptor is not None:
        if args.phase == 'watchdog':
            parser.error('independent watchdog cannot borrow its vanished controller lease')
        verify_target_lock(profile,lock_descriptor)
    if args.phase == 'watchdog':
        if args.unit_cache_500 or args.unit_cache_config or args.unit_cache_config_sha256:
            parser.error('watchdog mode comes only from its pinned descriptor')
        if not all((args.descriptor,args.descriptor_sha256,args.controller_pid,args.controller_start)):
            parser.error('pinned watchdog descriptor/controller required')
        value,pin = pinned_json(args.descriptor,args.descriptor_sha256)
        result = watchdog(profile,profile_pin,value,pin,args.controller_pid,args.controller_start)
        return 0 if result['complete'] else 1
    loaded=qualification=owned_reboot=None
    if args.phase=='rollback':
        from peer_profile import load_rollback_profile
        loaded=load_rollback_profile(args.peer_profile,args.peer_profile_sha256,profile)
        if validate_context(loaded['descriptor'].get('mappingPolicy',strict_context()))['mode']!=args.mapping_policy:
            parser.error('rollback mapping mode differs from immutable activation')
        if owned_topology is not None:
            topology_inputs=owned_topology.rollback_inputs(profile,loaded,lock_descriptor)
        inherited=loaded['report']['inputs']
        args.build_proof,args.build_sha256=inherited['build']['path'],inherited['build']['sha256']
        args.unit_cache_config,args.unit_cache_config_sha256=inherited['unitCacheConfig']['path'],inherited['unitCacheConfig']['sha256']
        if all(reboot_args):
            from peer_profile import load_owned_reboot_chain
            steps=[dict(emergency=dict(path=e,sha256=es),recovery=dict(path=r,sha256=rs)) for e,es,r,rs in zip(*reboot_args)]
            owned_reboot=load_owned_reboot_chain(loaded,steps,profile)
    if not all((args.build_proof,args.build_sha256,args.out)):
        parser.error('pinned closed build proof and new evidence directory required')
    build,build_pin = pinned_json(args.build_proof,args.build_sha256)
    plan = validate_build(build,profile)
    inputs = dict(profile=profile_pin,build=build_pin)
    if loaded is not None:inputs['peerProfile']=loaded['pin']
    if owned_reboot is not None:
        for number,step in enumerate(owned_reboot['steps']):
            inputs['ownedRebootEmergency'+str(number)]=step['emergency'];inputs['ownedRebootRecovery'+str(number)]=step['recovery']
        for number,pin in enumerate(owned_reboot['rawPins']):inputs['ownedRebootRaw'+str(number)]=pin
    if args.qualification_proof:
        from peer_profile import load_qualification
        qualification=load_qualification(args.qualification_proof,args.qualification_sha256,profile)
        inputs['qualification']=qualification['pin']
    config_plan=None
    if args.unit_cache_500:
        if not args.unit_cache_config or not args.unit_cache_config_sha256:
            parser.error('config trial requires pinned retained original config bytes')
        body,inputs['unitCacheConfig']=read_file(args.unit_cache_config,MAX_CONFIG)
        if inputs['unitCacheConfig']['sha256']!=args.unit_cache_config_sha256:
            parser.error('retained original config hash differs')
        _,config_plan=unit_cache_config(body)
        if qualification is not None and config_plan!=qualification['report']['unitCachePlan']:
            parser.error('current config plan differs from the exact qualified profile')
        plan.update(trialMode=mode,moduleChanged=False,mutationTarget='work/accel-ppp.conf',
            candidateSha256=plan['originalSha256'],unitCache=config_plan,
            binaryPatchSelected=False)
    reference=wire_pin=workload_plan=None
    if args.verify_workload:
        if args.phase not in ('plan','trial','activate','rollback') or not all((args.before,args.before_sha256,args.wire_clients,args.wire_sha256)):
            parser.error('functional plan/trial requires pinned before state and same-boot wire clients')
        reference,inputs['before'] = pinned_workload_json(args.before,args.before_sha256)
        wire,wire_pin = pinned_workload_json(args.wire_clients,args.wire_sha256);inputs['wireClients']=wire_pin
        workload_plan=workload_inputs(reference,wire)
        if loaded is not None:
            from host_peer import kernel_proof
            baseline=loaded['baseline'] if owned_reboot is None else owned_reboot['state']
            if owned_topology is not None:
                if inputs['before']!=topology_inputs['state'] or wire_pin!=topology_inputs['wire']:
                    parser.error('topology rollback requires exact same-controller qualified state/ACK pins')
                baseline=reference
            if owned_reboot is not None and (inputs['before']!=owned_reboot['statePin'] or wire_pin!=owned_reboot['wirePin']):
                parser.error('owned reboot rollback requires exact recovered full state and new ACK proof')
            for key in ('boot','config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
                if baseline['snapshot'].get(key)!=reference['snapshot'].get(key):parser.error('rollback reference changed '+key)
            if args.mapping_policy=='configured':
                kernel_transition(baseline,reference,loaded['descriptor']['mappingPolicy'])
            else:
                kernel_proof(baseline['snapshot'],reference['snapshot'],baseline['inventory'],reference['inventory'],
                    require_recreated=False,allow_remap=False)
    recovery = prepared = None
    if args.phase == 'prepare':
        if not all((args.manual_recovery,args.manual_sha256,args.baseline_forwarding,args.forwarding_sha256,
                args.cold_proof,args.cold_sha256)):
            parser.error('pinned closed manual recovery, forwarding and cold saved-image proof required')
        manual,inputs['manualRecovery'] = pinned_json(args.manual_recovery,args.manual_sha256)
        forwarding,inputs['baselineForwarding'] = pinned_json(args.baseline_forwarding,args.forwarding_sha256)
        cold,inputs['coldProof'] = pinned_json(args.cold_proof,args.cold_sha256)
        current_rollback=None
        if args.current_owned_rollback:
            from peer_profile import restored_rollback_witness
            current_rollback=restored_rollback_witness(args.current_owned_rollback,args.current_owned_rollback_sha256,profile)
            inputs['currentOwnedRollback']=current_rollback['rollback']
            for number,pin in enumerate(current_rollback['rawPins']):inputs['currentOwnedRollbackRaw'+str(number)]=pin
        recovery_options = {'current_rollback':current_rollback} if current_rollback is not None else {}
        if args.mapping_policy == 'configured' and (cold.get('mappingPolicyMode') == 'configured'
                or any(key in cold for key in ('mappingPolicy','mappingPolicyWitness'))):
            context = validate_context(cold.get('mappingPolicy'))
            if (context['mode'] != 'configured'
                    or validate_witness(cold.get('mappingPolicyWitness'),context) != context):
                raise ValueError('pinned configured cold preparation context/witness differs')
            recovery_options['mapping_policy_context'] = context
        recovery = recovery_inputs(manual,inputs['manualRecovery'],forwarding,inputs['baselineForwarding'],
            cold,inputs['coldProof'],profile,profile_pin,**recovery_options)
    if args.phase in ('trial','activate'):
        if not all((args.prepare_proof,args.prepare_sha256)):parser.error('pinned completed preparation required')
        prior,inputs['preparation'] = pinned_json(args.prepare_proof,args.prepare_sha256)
        if (prior.get('case') != trial_case(mode) or trial_mode(prior)!=mode or prior.get('phase') != 'prepare'
                or prior.get('state') != 'closed' or prior.get('complete') is not True
                or prior.get('sourceUnchanged') is not True or prior.get('inputsUnchanged') is not True
                or prior.get('toolHashes') != source_pins() or prior.get('inputs',{}).get('build') != build_pin
                or (args.unit_cache_500 and (prior.get('unitCachePlan')!=config_plan
                    or prior.get('inputs',{}).get('unitCacheConfig')!=inputs['unitCacheConfig']))):
            parser.error('same-source closed completed preparation/build required')
        prepared = prior['preparation']
        policy=validate_context(prepared.get('mappingPolicy',strict_context()))
        if policy['mode']!=args.mapping_policy or policy['mode']=='configured' and (
                prior.get('mappingPolicy')!=policy or prior.get('mappingPolicyWitness')!=prepared.get('mappingPolicyWitness')
                or validate_witness(prepared.get('mappingPolicyWitness'),policy)!=policy):
            parser.error('prepared mapping policy mode/raw seal differs')
    out = path_no_links(args.out)
    if out.is_relative_to(RIG.parent):parser.error('evidence must be outside public source')
    out.mkdir(parents=True,mode=0o700,exist_ok=False)
    report = dict(schema=1,case=trial_case(mode),trialMode=mode,phase=args.phase,complete=False,acceptance=False,
        hostTrialOnly=not args.verify_workload,workloadVerified=False,state='running',target='bm-scale-s500',ssh='127.0.0.1:2222',
        verifyWorkload=args.verify_workload,coldAccepted=False,coldCycles=args.cold_cycles,
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),inputs=inputs,toolHashes=source_pins(),plan=plan,
        limits=dict(maxReportArtifactBytes=32*1024**2,maxFileBytes=MAX_FILE,maxModuleBytes=MAX_MODULE,
            maxSavedImageBytes=MAX_IMAGE,maxEvents=MAX_EVENTS,maxTrialSeconds=COLD_SECONDS if args.cold_cycles else MAX_SECONDS,
            stopSeconds=STOP_SECONDS,startSeconds=START_SECONDS,watchdogSeconds=COLD_WATCH_SECONDS if args.cold_cycles else WATCH_SECONDS,
            recoveryReserveSeconds=COLD_RECOVERY_RESERVE if args.cold_cycles else 120),
        recoveryPending=False,scope=('one owned peer module; full same-boot strict workload before/patched/original; no guest repair'
            if args.verify_workload else 'one owned peer module; original→patched server readiness→original; root workload verification separate'))
    if workload_plan is not None:report['workloadPlan']=workload_plan
    if args.mapping_policy=='configured':
        report['requestedMappingPolicy']='configured'
        sealed=loaded['descriptor'] if loaded is not None else prepared
        if sealed is not None:
            report.update(mappingPolicy=validate_context(sealed.get('mappingPolicy')),
                          mappingPolicyWitness=sealed.get('mappingPolicyWitness'))
            validate_witness(report['mappingPolicyWitness'],report['mappingPolicy'])
    if config_plan is not None:
        report.update(unitCachePlan=config_plan,moduleChanged=False)
        report['limits']['maxPeerConfigBytes']=MAX_CONFIG
        report['scope']='one fixed owned peer config; original→unit-cache=500→original; original binary/module/threads/echo unchanged'
    if managed:
        report.update(managedActive=False,managedProfile=True)
        from host_peer import process_start
        report['controller']=dict(pid=os.getpid(),start=process_start(os.getpid()))
        report['scope']='fixed managed unit-cache500 profile; immutable activation and separate explicit verified rollback; no endurance acceptance'
    if args.cold_cycles:
        report['scope']='one owned peer module; same patched peer across continuous cold boots; original peer and strict workload restored'
        report['limits']['linkedColdForwardingArtifactBytes']=28*1024**2
        if config_plan is not None:
            report['scope']='one fixed owned peer config; same unit-cache=500 peer across existing continuous cold controller; original config/peer and strict workload restored'
    def save():save_report(out/'result.json',report)
    reader = trial = guard = functional = None;started = time.monotonic();save()
    try:
        if args.phase == 'plan':report['complete'] = True
        else:
            lock_path = path_no_links(pathlib.Path(profile['rigRoot'])/'work/bm-test.lock')
            if lock_path.exists():read_file(lock_path,4096)
            with target_lock(profile) if lock_descriptor is None else contextlib.nullcontext(lock_descriptor) as lease:
                verify_target_lock(profile,lease)
                if args.phase=='prepare':reader = ReadCommands(out,seconds=180)
                vm = BoundedConsole(profile,out,report)
                try:
                    if args.phase == 'prepare':
                        kwargs={'unit_cache':config_plan} if config_plan is not None else {}
                        if args.current_original_readiness:kwargs['current_original_readiness']=True
                        if args.mapping_policy=='configured':kwargs['mapping_policy']='configured'
                        report['preparation'] = prepare_report(profile,profile_pin,build,build_pin,recovery,vm,reader,**kwargs)
                        if args.mapping_policy=='configured':
                            report.update(mappingPolicy=report['preparation']['mappingPolicy'],
                                          mappingPolicyWitness=report['preparation']['mappingPolicyWitness'])
                        report['complete'] = True
                    else:
                        if loaded is not None:
                            from peer_profile import PeerProfileGuard,stage_rollback
                            if owned_topology is not None:
                                report['activationBoundary']=owned_topology.verify('rollback-topology-before')
                                descriptor=stage_rollback(profile,loaded,report,save,vm,out/'result.json',owned_topology=owned_topology,lease=lease)
                            elif owned_reboot is None:
                                report['activationBoundary']=PeerProfileGuard(vm,loaded,lease).verify('rollback-before')
                                descriptor=stage_rollback(profile,loaded,report,save,vm,out/'result.json')
                            else:
                                from peer_profile import verify_owned_reboot
                                report['activationBoundary']=verify_owned_reboot(vm,loaded,owned_reboot,lease,'rollback-owned-reboot')
                                descriptor=stage_rollback(profile,loaded,report,save,vm,out/'result.json',owned_reboot=owned_reboot)
                        else:descriptor = stage_trial(profile,prepared,build,build_pin,report,save,vm,out/'result.json')
                        guard = WatchdogChild(profile_pin,report['descriptor'],descriptor['private'])
                        try:
                            guard.arm(report);report['watchdogArmed'] = True;save()
                            # Independent validation/ACK has its own startup bound.
                            # Workload and restoration budgets start only afterwards.
                            reader=ReadCommands(out,seconds=COLD_SECONDS if args.cold_cycles else MAX_SECONDS)
                            trial = Trial(profile,descriptor,report,reader,save)
                            if args.verify_workload:
                                factory=ColdFunctionalWorkload if args.cold_cycles else FunctionalWorkload
                                extra=dict(cycles=args.cold_cycles) if args.cold_cycles else {}
                                functional=factory(profile,vm,report,save,reader,lease,reference,wire_pin,**extra)
                                functional.trial=trial;trial.deadline=functional.io.deadline
                                trial.reader=SharedHostReads(reader,functional.io)
                            if owned_topology is not None:
                                try:
                                    report['topologyHandoff']=owned_topology.transfer_watchdog(guard,report['descriptor']);save()
                                except (Exception,KeyboardInterrupt) as transfer_error:
                                    report.update(topologyTransferFailed=True,recoveryOnly=True,recoveryPending=True,
                                        handoffError=type(transfer_error).__name__+': '+str(transfer_error)[:2048])
                                    save();raise
                            if args.phase=='activate':
                                trial.activate(before=functional.before,patched=functional.patched)
                                report['complete']=report.get('activationPrepared') is True
                            elif args.phase=='rollback':
                                functional.before();trial.restore();functional.original()
                                report['workloadVerified']=report['workload'].get('originalWorkloadRestored') is True
                                report['complete']=report.get('originalFileRestored') is True and report.get('originalServerReady') is True and report['workloadVerified']
                            elif functional is None:trial.run()
                            else:
                                trial.run(before=functional.before,patched=functional.patched)
                                if report.get('originalServerReady') is True:functional.original()
                                report['workloadVerified']=(report['workload'].get('patchedWorkloadVerified') is True
                                    and report['workload'].get('originalWorkloadRestored') is True)
                                report['complete']=report['complete'] and report['workloadVerified']
                        except (Exception,KeyboardInterrupt) as error:
                            report['complete'] = False
                            report.setdefault('error',type(error).__name__+': '+str(error)[:2048])
                            try:
                                if owned_topology is not None and not report.get('topologyHandoff'):
                                    report.update(topologyTransferFailed=True,recoveryOnly=True,recoveryPending=True)
                                elif trial is not None:trial.restore()
                                else:report['recoveryPending']=True
                            except (Exception,KeyboardInterrupt) as rollback:
                                report.update(recoveryPending=True,rollbackError=type(rollback).__name__+': '+str(rollback)[:2048])
                            save()
                finally:
                    if functional is not None:
                        try:
                            report['workloadChildCleanupBeforeUnlock']=functional.io.cleanup()
                            if (not report['workloadChildCleanupBeforeUnlock']['stopped']
                                    or report['workloadChildCleanupBeforeUnlock'].get('errors')):report['complete']=False
                        except BaseException as error:
                            report['complete']=False;report['workloadCleanupError']=type(error).__name__+': '+str(error)[:512]
                    if owned_topology is not None and report.get('topologyHandoff'):
                        try:
                            if report.get('workloadVerified') is not True or report.get('recoveryPending'):
                                raise ValueError('owned topology closing fence requires strict original workload restoration')
                            from peer_profile import topology_rollback_boundary
                            functional.guard()
                            report['topologyCleanupBoundary']=topology_rollback_boundary(vm,descriptor,profile,lease)
                            functional.guard();save()
                        except (Exception,KeyboardInterrupt) as error:
                            report.update(complete=False,recoveryPending=True,
                                topologyCleanupError=type(error).__name__+': '+str(error)[:2048])
                            save()
                    try:
                        report['childCleanupBeforeUnlock'] = reader.close() if reader is not None else dict(stopped=True)
                        if not report['childCleanupBeforeUnlock']['stopped']:report['complete'] = False
                    except BaseException as error:
                        report['complete'] = False;report['cleanupErrorBeforeUnlock'] = type(error).__name__+': '+str(error)[:512]
                    if args.phase=='activate' and trial is not None:
                        try:
                            report['inputsUnchanged']=all(verify_input_pin(pin) for pin in inputs.values())
                            report['sourceUnchanged']=source_pins()==report['toolHashes']
                            validate_build(build,profile);trial.guard()
                            report['complete']=report['complete'] and report['inputsUnchanged'] and report['sourceUnchanged']
                            if report['complete']:
                                report['managedActive']=True;save()
                            else:
                                trial.restore();report['managedActive']=False;save()
                        except (Exception,KeyboardInterrupt) as error:
                            report.update(complete=False,managedActive=False)
                            report.setdefault('error',type(error).__name__+': '+str(error)[:2048])
                            try:trial.restore()
                            except (Exception,KeyboardInterrupt) as rollback:
                                report.update(recoveryPending=True,rollbackError=type(rollback).__name__+': '+str(rollback)[:2048])
                            save()
                    if guard is not None:
                        try:
                            if (((report.get('originalFileRestored') is True and report.get('originalServerReady') is True)
                                    or (args.phase=='activate' and report.get('managedActive') is True and report.get('complete') is True))
                                    and not report.get('recoveryPending') and report.get('childCleanupBeforeUnlock',{}).get('stopped') is True):
                                if functional is not None and report.get('workloadChildCleanupBeforeUnlock',{}).get('stopped') is not True:
                                    report['watchdogCleanup']=guard.pending()
                                elif report.get('topologyTransferFailed'):report['watchdogCleanup']=guard.pending()
                                elif owned_topology is not None and (report.get('topologyCleanupError') or not report.get('topologyCleanupBoundary')):
                                    report['watchdogCleanup']=guard.pending()
                                else:report['watchdogCleanup'] = guard.disarm()
                                if not report['watchdogCleanup']['stopped'] or report['watchdogCleanup'].get('exit') != 0:report['complete'] = False
                            else:report['watchdogCleanup'] = guard.pending()
                        except BaseException as error:
                            report['complete'] = False;report['watchdogCleanupError'] = type(error).__name__+': '+str(error)[:512]
                    if args.phase=='activate' and trial is not None and report.get('managedActive') and not report['complete']:
                        # A failed disarm is not a durable managed activation.
                        # Restore while the same lease and owned inode pair are still held.
                        report['managedActive']=False
                        try:
                            trial.restore()
                            if guard is not None:report['watchdogCleanupRetry']=guard.disarm()
                        except (Exception,KeyboardInterrupt) as error:
                            report.update(recoveryPending=True,rollbackError=type(error).__name__+': '+str(error)[:2048])
                        save()
                    if trial is not None:
                        try:trial.close();trial = None
                        except BaseException as error:
                            report['complete'] = False;report['trialCleanupError'] = type(error).__name__+': '+str(error)[:512]
    except (Exception,KeyboardInterrupt) as error:
        report['complete'] = False;report.setdefault('error',type(error).__name__+': '+str(error)[:2048])
        if args.phase in ('trial','activate','rollback') and not report.get('originalServerReady'):report['recoveryPending'] = True
    finally:
        if reader is not None:
            report.update(reads=reader.records,artifactBytes=reader.bytes)
            try:
                report['childCleanup'] = reader.close()
                if not report['childCleanup']['stopped']:report['complete'] = False
            except BaseException as error:
                report['complete'] = False;report['cleanupError'] = type(error).__name__+': '+str(error)[:512]
        if functional is not None:
            report['workloadReads']=functional.io.records
            report['workloadArtifactBytes']=functional.io.bytes+functional.io.extra_bytes
            try:
                report['workloadChildCleanup']=functional.io.cleanup()
                if not report['workloadChildCleanup']['stopped'] or report['workloadChildCleanup'].get('errors'):report['complete']=False
                if reader.bytes+report['workloadArtifactBytes']>32*1024**2:
                    report['complete']=False;report['workloadCleanupError']='combined captured artifact byte bound exceeded'
            except BaseException as error:
                report['complete']=False;report['workloadCleanupError']=type(error).__name__+': '+str(error)[:512]
        if trial is not None:
            try:trial.close()
            except BaseException as error:report['trialCleanupError'] = type(error).__name__+': '+str(error)[:512]
        if guard is not None and report.get('watchdogCleanup',{}).get('disarmed') and not report['watchdogCleanup'].get('stopped'):
            try:report['watchdogCleanupRetry'] = guard.disarm()
            except BaseException as error:report['watchdogCleanupError'] = type(error).__name__+': '+str(error)[:512]
        try:
            report['inputsUnchanged'] = all(verify_input_pin(pin) for pin in inputs.values())
            report['sourceUnchanged'] = source_pins() == report['toolHashes']
            validate_build(build,profile)
        except Exception as error:
            report['inputsUnchanged'] = report['sourceUnchanged'] = False
            report['provenanceError'] = type(error).__name__+': '+str(error)[:512]
        report['complete'] = report['complete'] and report['inputsUnchanged'] and report['sourceUnchanged']
        if any(report.get(k) for k in ('error','rollbackError','cleanupErrorBeforeUnlock','cleanupError','watchdogCleanupError','trialCleanupError','workloadCleanupError','handoffError','topologyTransferFailed','recoveryOnly','topologyCleanupError')):
            report['complete'] = False
        if args.phase=='activate' and report.get('managedActive') and not report['complete']:
            report['recoveryPending']=True
            report['recoveryInstruction']='use --phase rollback with this exact activation journal SHA and fresh strict before/ACK inputs; endurance loader refuses incomplete activation'
        report.update(state='closed',finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(),elapsedSeconds=time.monotonic()-started)
        save()
    print(json.dumps({key:report.get(key) for key in ('phase','complete','verifyWorkload','workloadVerified',
        'originalFileRestored','originalServerReady','recoveryPending','error','rollbackError')}))
    return 0 if report['complete'] else 1


if __name__ == '__main__':raise SystemExit(main())
