#!/usr/bin/env python3
"""Extra real subscriber diagnostics; never performance/notify acceptance."""
import argparse
import contextlib
import json
import os
import pathlib
import re
import runpy

from host_underlay import decode, host_identity, path_no_links, read_file, scale_profile
from lab_session import LabSession
from notify_measurement import NotifyCapture, UNKNOWN
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, source_hashes, target_lock
import vm_boot
import notify_named_metrics as named_metrics


def receiver_source():
    """Derive the opt-in source from this frozen CLI, never from an override."""
    source=RIG.parent
    if source.name!='source':raise ValueError('all receivers require a frozen source candidate')
    body,pin=read_file(source.parent/'source-hashes.json',8<<20)
    manifest=decode(body)
    if type(manifest) is not dict:raise ValueError('all receivers source manifest unread')
    for name in ('measure-notify-vm.py','notify_ordinary_receivers.py','notify_receiver_trace.py',
                 'notify_receiver_window.py','build-notify-receiver-trace.py','notify-receiver-trace.uc.template'):
        if manifest.get('rig/'+name)!=fingerprint(source/'rig'/name):
            raise ValueError('all receivers frozen source correspondence differs: '+name)
    return source,pin


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('profile','out'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--mode',choices=('passive','reconnect','backlog','ordinary-actor'),default='passive')
    parser.add_argument('--seconds',type=int,default=10)
    parser.add_argument('--section',default='r5101')
    parser.add_argument('--wire-clients');parser.add_argument('--wire-sha256')
    parser.add_argument('--peer-profile');parser.add_argument('--peer-profile-sha256')
    parser.add_argument('--queue-probe')
    parser.add_argument('--queue-samples',type=int,default=30)
    parser.add_argument('--queue-interval-ms',type=int,default=100)
    parser.add_argument('--actor-preflight',action='store_true')
    parser.add_argument('--actor-scale',action='store_true',help='Explicit isolated500WAN/1000LAN ordinary target; requires current managed profile and ACK pins')
    parser.add_argument('--actor-inspect-kit')
    parser.add_argument('--actor-hotplug-audit');parser.add_argument('--actor-hotplug-audit-sha256')
    parser.add_argument('--actor-source-tracer')
    parser.add_argument('--actor-source-forks',action='store_true')
    parser.add_argument('--actor-selected-socket-ledger',action='store_true')
    parser.add_argument('--actor-selected-native-profile');parser.add_argument('--actor-selected-native-profile-sha256')
    parser.add_argument('--actor-selected-native-bookends');parser.add_argument('--actor-selected-native-bookends-sha256')
    parser.add_argument('--actor-subscriber-census',action='store_true')
    parser.add_argument('--actor-all-receivers',action='store_true')
    parser.add_argument('--actor-signal-probe',action='store_true')
    parser.add_argument('--actor-timeout-probe',action='store_true')
    parser.add_argument('--actor-disconnect-probe',action='store_true')
    parser.add_argument('--actor-netifd-context',action='store_true')
    parser.add_argument('--actor-netifd-context-join',action='store_true')
    parser.add_argument('--actor-netifd-executable');parser.add_argument('--actor-netifd-library')
    parser.add_argument('--actor-ordinary-context',action='store_true')
    parser.add_argument('--actor-p2-probe')
    parser.add_argument('--actor-p2-full-input',action='store_true')
    parser.add_argument('--actor-finite-delivery',action='store_true')
    parser.add_argument('--maintenance',action='store_true');parser.add_argument('--plan',action='store_true')
    args=parser.parse_args(argv)
    if args.actor_scale and args.mode!='ordinary-actor':parser.error('actor scale requires ordinary actor mode')
    if args.actor_selected_socket_ledger and not (args.actor_source_forks and args.actor_p2_full_input and args.actor_ordinary_context
            and args.actor_all_receivers and args.actor_source_tracer and args.actor_p2_probe):
        parser.error('selected socket ledger requires explicit fork/full-P2/ordinary-context/all-receiver/source composition')
    native_args=(args.actor_selected_native_profile,args.actor_selected_native_profile_sha256,args.actor_selected_native_bookends,args.actor_selected_native_bookends_sha256)
    if any(native_args) and (not all(native_args) or not args.actor_selected_socket_ledger):
        parser.error('selected native report and bookends require paired paths/checksums and selected ledger')
    if any(native_args) and any(re.fullmatch('[a-f0-9]{64}',value) is None for value in (native_args[1],native_args[3])):
        parser.error('selected native checksums must be lowercase SHA256')
    if args.actor_p2_full_input and (args.mode!='ordinary-actor' or not args.actor_p2_probe or not args.actor_source_tracer
            or not args.actor_all_receivers or args.actor_preflight or args.actor_inspect_kit or args.actor_subscriber_census
            or args.actor_signal_probe or args.actor_timeout_probe or args.actor_disconnect_probe or args.actor_netifd_context or args.actor_netifd_context_join):
        parser.error('P2 full input requires explicit ordinary all-receiver/P2/source mutation without preflight/probe/inspection/undo')
    if args.actor_source_forks and (args.mode!='ordinary-actor' or not args.actor_source_tracer or (args.actor_finite_delivery and not args.actor_selected_socket_ledger)
            or args.actor_preflight or args.actor_inspect_kit or args.actor_subscriber_census
            or args.actor_signal_probe or args.actor_timeout_probe or args.actor_disconnect_probe or args.actor_netifd_context or args.actor_netifd_context_join):
        parser.error('fork source diagnostic requires ordinary source mutation and refuses finite delivery/preflight/probe/inspection/undo')
    if not args.maintenance or not 1<=args.seconds<=10:
        parser.error('explicit isolated --maintenance and seconds1..10 required')
    if bool(args.peer_profile)!=bool(args.peer_profile_sha256):parser.error('managed activation path/hash together')
    if bool(args.wire_clients)!=bool(args.wire_sha256):parser.error('wire path/hash together')
    if bool(args.actor_hotplug_audit)!=bool(args.actor_hotplug_audit_sha256):parser.error('actor hotplug audit path/hash together')
    if args.actor_netifd_context_join and not args.actor_netifd_context:
        parser.error('netifd context join requires explicit standalone context flag')
    if bool(args.actor_netifd_context or args.actor_ordinary_context)!=bool(args.actor_netifd_executable) or bool(args.actor_netifd_context or args.actor_ordinary_context)!=bool(args.actor_netifd_library):
        parser.error('netifd context requires explicit flag and paired local executable/library inputs')
    if args.actor_finite_delivery and not (args.actor_all_receivers and args.actor_ordinary_context and args.actor_p2_probe and args.actor_source_tracer):
        parser.error('finite delivery requires all receivers, ordinary context, exact P2 and source tracer')
    if args.actor_ordinary_context and (not args.actor_all_receivers or not args.actor_p2_probe or not args.actor_source_tracer or args.actor_netifd_context or args.actor_netifd_context_join or args.actor_preflight):
        parser.error('ordinary context requires explicit all-receiver/P2/source mutation composition')
    if args.actor_p2_probe and (not args.actor_all_receivers or not args.actor_source_tracer or args.actor_preflight):
        parser.error('P2 requires explicit all-receiver/source mutation composition')
    if args.mode!='ordinary-actor' and (args.actor_preflight or args.actor_hotplug_audit or args.actor_inspect_kit or args.actor_source_tracer or args.actor_subscriber_census or args.actor_all_receivers or args.actor_signal_probe or args.actor_timeout_probe or args.actor_disconnect_probe or args.actor_netifd_context or args.actor_ordinary_context or args.actor_p2_probe or args.actor_finite_delivery):
        parser.error('actor flags require --mode ordinary-actor')
    if args.mode!='backlog' and (args.queue_probe or args.queue_samples!=30 or args.queue_interval_ms!=100):
        parser.error('queue flags require --mode backlog')
    audit=audit_pin=source_tracer=source_tracer_pin=None
    receiver_root=receiver_pin=None
    netifd_inputs=netifd_input_pins=p2_path=p2_pin=None
    selected_native=None
    if args.mode=='ordinary-actor':
        from notify_ordinary_owner import exact_target, audit_input
        if args.actor_disconnect_probe and (not args.actor_timeout_probe or not args.actor_preflight):
            parser.error('disconnect probe requires explicit --actor-timeout-probe --actor-preflight')
        if args.seconds!=10 or args.section!='r5101' or not args.actor_scale and (args.wire_clients or args.peer_profile):
            parser.error('ordinary actor does not accept reconnect/subscriber overrides')
        if args.actor_scale and (not args.wire_clients or not args.peer_profile):
            parser.error('scale actor requires exact current managed profile and ACK pins')
        if args.actor_scale and not args.actor_preflight and not (args.actor_all_receivers and args.actor_selected_socket_ledger):
            parser.error('scale mutation requires original complete selected three-receiver composition')
        if args.actor_netifd_context and (not args.actor_preflight or args.actor_source_tracer or args.actor_subscriber_census
                or args.actor_signal_probe or args.actor_inspect_kit or args.actor_hotplug_audit
                or args.actor_timeout_probe or args.actor_ordinary_context or getattr(args,'actor_all_receivers',False)):
            # Standalone context cannot share a receiver mutation lifecycle.
            parser.error('netifd context requires standalone read-only preflight without other actor overrides')
        if args.actor_signal_probe and (not args.actor_preflight or args.actor_source_tracer or args.actor_subscriber_census
                or args.actor_inspect_kit or args.actor_hotplug_audit):
            parser.error('source signal probe requires standalone read-only preflight without other actor overrides')
        if args.actor_timeout_probe and (not args.actor_preflight or args.actor_source_tracer or args.actor_subscriber_census
                or args.actor_signal_probe or args.actor_netifd_context or args.actor_ordinary_context or args.actor_all_receivers or args.actor_inspect_kit or args.actor_hotplug_audit):
            parser.error('source timeout probe requires standalone preflight without other actor overrides')
        if args.actor_all_receivers and (args.actor_preflight or args.actor_subscriber_census or args.actor_inspect_kit):
            parser.error('all receivers require ordinary mutation without preflight/census/inspection')
        if args.actor_source_tracer and (args.actor_preflight or args.actor_inspect_kit):
            parser.error('source diagnostic is incompatible with preflight/inspection')
        if args.actor_subscriber_census and (not args.actor_preflight or args.actor_source_tracer or args.actor_inspect_kit):
            parser.error('subscriber census requires read-only preflight without source/inspection')
        if args.actor_inspect_kit and (not args.actor_preflight or not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+',args.actor_inspect_kit)):
            parser.error('actor inspection requires --actor-preflight and exact retained private kit path')
        # The reviewed audit is joined to the exact selected target below.

        if not args.plan and not args.actor_preflight and not args.actor_hotplug_audit:
            parser.error('ordinary mutation requires reviewed exact-body --actor-hotplug-audit and SHA256; use --actor-preflight to retain bodies')
        if args.actor_netifd_context or args.actor_ordinary_context:
            from notify_ordinary_owner import context_inputs
            netifd_inputs=(args.actor_netifd_executable,args.actor_netifd_library)
            netifd_input_pins=[value[1] for value in context_inputs(*netifd_inputs)]
        if args.actor_p2_probe:
            import notify_p2_capture as p2
            p2_path=pathlib.Path(args.actor_p2_probe)
            p2_body,p2_pin=read_file(p2_path,p2.STDOUT_CAP)
            if p2_pin['sha256']!=p2.BINARY_SHA256 or len(p2_body)!=p2.BINARY_BYTES:
                parser.error('exact retained P2 binary required')
        if args.actor_source_tracer:
            import notify_source_capture as source
            source_tracer=source.verified_binary(args.actor_source_tracer)
            _,source_tracer_pin=source.read_file(source_tracer,32<<20)
            source.require(source_tracer_pin['sha256']==source.BINARY_SHA256,'exact retained CLI tracer hash')
        if any(native_args):
            selected_native={}
            for key,name,wanted in (('report',native_args[0],native_args[1]),('bookends',native_args[2],native_args[3])):
                _,pin=read_file(name,8<<20)
                if pin['sha256']!=wanted:parser.error('selected native '+key+' checksum differs')
                selected_native[key]=pin
    if args.mode=='backlog':
        from sampled_ubusd_queue import limits, target, probe_input
        if not args.queue_probe:parser.error('backlog requires explicit --queue-probe retained binary')
        if args.wire_clients or args.peer_profile or args.seconds!=10 or args.section!='r5101':
            parser.error('backlog does not accept reconnect/subscriber options')
        limits(args.queue_samples,args.queue_interval_ms)
        _,queue_pin=probe_input(args.queue_probe)
    if args.mode=='reconnect' and not all((args.wire_clients,args.peer_profile)):
        parser.error('controlled reconnect requires current managed activation and current ACK pins')
    profile=load_profile(args.profile)
    if args.mode=='backlog':
        target(profile)
    elif args.mode=='ordinary-actor':
        actor_target=exact_target(profile,scale=args.actor_scale)
        if args.actor_hotplug_audit:
            audit,audit_pin=audit_input(args.actor_hotplug_audit,args.actor_hotplug_audit_sha256,target_context=actor_target)
    elif profile['role']!='scale' or (profile['host'],profile['port'])!=('127.0.0.1',2222):
        parser.error('only bm-scale-s500127.0.0.1:2222')
    if not args.plan and (os.name!='posix' or os.geteuid()!=0):parser.error('root POSIX required')
    if args.actor_all_receivers:receiver_root,receiver_pin=receiver_source()
    out=path_no_links(pathlib.Path(args.out).absolute())
    if out.exists() or out.is_relative_to(RIG.parent):parser.error('new external evidence required')
    wire_pin=None
    if args.wire_clients:
        _,wire_pin=read_file(args.wire_clients)
        if wire_pin['sha256']!=args.wire_sha256:parser.error('ACK input checksum differs')
    loaded=None
    if args.peer_profile:
        from peer_profile import load_managed_profile
        loader=load_managed_profile
        if args.mode=='ordinary-actor':
            from peer_profile import load_ordinary_profile
            loader=load_ordinary_profile
        loaded=loader(args.peer_profile,args.peer_profile_sha256,profile)
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,case='notify-extra-subscriber-diagnostic',complete=False,collectionComplete=False,
        measurementComplete=False,acceptance=False,liveReady=False,calibrated=False,
        target='bm-scale-s500',ssh='127.0.0.1:2222',mode=args.mode,seconds=args.seconds,
        toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),wire=wire_pin,
        metrics={key:None for key in UNKNOWN},
        scope='extra subscriber capture; no source/broker/product fold causal identity or common-clock proof')
    vm=LabSession(profile,out,report)
    if args.mode=='ordinary-actor':
        report.update(case='ordinary-notify-fixture-qualification',target=profile['name'],ssh=profile['host']+':'+str(profile['port']),
            actorQualified=False,preflightOnly=args.actor_preflight,readOnly=args.actor_preflight,globalNotifyAccepted=False,current500Wan1000LanAccepted=False,
            hotplugAudit=audit_pin,scope='five idle proto-none fixture up requests plus extra subscriber; no product callback, delivery loss or 500 WAN qualification')
        if source_tracer is not None:
            report.update(case='ordinary-notify-source-candidate-diagnostic',sourceCaptureRequested=True,
                sourceTracer=source_tracer_pin,ptraceDiagnostic=True,tracedLatencyPerformanceAcceptance=False,
                sourceComplete=False,peerSocketQualified=False,exclusiveWriterQualified=False,liveProfileQualified=False,sourceCollectionComplete=False,
                scope='five ordinary fixture up requests with source sendmsg candidates and extra observer; diagnostic ptrace; source/peer/exclusive writer and delivery joins unqualified')
            if args.actor_source_forks:
                report.update(forkDiagnosticRequested=True,descriptorHistoryQualified=False,
                    finiteDescendantNoninterferenceQualified=False,
                    scope='finite follow-fork raw/lineage/write-attempt diagnostic; descriptor/socket history and delivery unqualified')
        if args.actor_subscriber_census:
            from notify_subscriber_census import LIMITS, UBUSD_SHA256
            report.update(case='ordinary-notify-subscriber-census-preflight',subscriberCensusRequested=True,
                subscriberCensusComplete=False,sourceComplete=False,peerSocketQualified=False,
                exclusiveWriterQualified=False,continuousGraphQualified=False,ptraceDiagnostic=False,
                subscriberCensusLimits=dict(LIMITS),subscriberCensusPhysicalSeconds=5,
                exactUbusdSha256=UBUSD_SHA256,
                scope='read-only bounded two matching ubusd subscription graph samples; no roles, peer, exclusive writer, continuous graph or delivery qualification')
        if args.actor_all_receivers:
            report.update(case='ordinary-notify-all-receivers-diagnostic',allReceiversRequested=True,
                receiverCollectionComplete=False,receiverCohortComplete=False,receiverNormalUndoComplete=False,
                receiverSource=dict(path=str(receiver_root),manifest=receiver_pin),sourceComplete=False,
                peerSocketQualified=False,exclusiveWriterQualified=False,liveProfileQualified=False,
                physicalJoint8MiBCap=False,
                scope='five ordinary fixture up requests with all three product callbacks/folds and existing observer; optional source candidates; no global/source/peer/exclusive writer/delivery or 500 WAN qualification')
        if args.actor_signal_probe:
            from notify_source_signal import STDOUT_CAP, STDERR_CAP, OUTER_SECONDS
            report.update(case='ordinary-source-signal-probe-preflight',sourceSignalProbeRequested=True,
                sourceSignalProbeComplete=False,sourceComplete=False,ptraceDiagnostic=False,
                sourceSignalProbeLimits=dict(stdoutBytes=STDOUT_CAP,stderrBytes=STDERR_CAP,legSeconds=OUTER_SECONDS),
                scope='read-only direct/trampoline SIGCHLD mask and uloop callback ancestry diagnostic; no source capture, fixture or acceptance')
        if args.actor_netifd_context:
            from notify_netifd_context import LIMITS, NETIFD_SHA256, LIBUBUS_SHA256
            report.update(case='ordinary-netifd-context-preflight',netifdContextRequested=True,
                netifdContextComplete=False,netifdContextInputs=netifd_input_pins,
                sourceComplete=False,peerSocketQualified=False,exclusiveWriterQualified=False,
                continuousGraphQualified=False,ptraceDiagnostic=False,netifdContextLimits=dict(LIMITS),
                netifdContextPhysicalSeconds=2,exactNetifdSha256=NETIFD_SHA256,exactLibubusSha256=LIBUBUS_SHA256,
                scope='read-only bounded two matching netifd context samples; no source, peer, graph continuity or delivery qualification')
        if args.actor_netifd_context_join:
            report.update(netifdContextJoinRequested=True,sampledProtocolIdentityQualified=False,
                scope='fresh bounded broker census followed by sampled netifd projection under identical five epochs; no atomicity/ABA/continuity/source/delivery grant')
        if args.actor_timeout_probe:
            from notify_source_timeout_probe import STDOUT_CAP, STDERR_CAP, OWNED_TOTAL_CAP, REMOTE_SECONDS, LOCAL_SECONDS
            report.update(case='ordinary-source-timeout-probe-preflight',sourceTimeoutProbeRequested=True,
                sourceTimeoutProbeComplete=False,sourceTimeoutCollectionComplete=False,launcherQualified=False,
                capabilityQualified=False,hardWallQualified=False,callbacksQualified=False,
                sourceComplete=False,ptraceDiagnostic=False,ownedProcessDiagnostic=True,readOnly=bool(args.plan),
                sourceTimeoutProbeLimits=dict(stdoutBytes=STDOUT_CAP,stderrBytes=STDERR_CAP,remoteSeconds=REMOTE_SECONDS,
                    localSeconds=LOCAL_SECONDS,wallTestSeconds=1,loopTimerMs=1000,
                    legacyTransport=dict(stdoutBytes=STDOUT_CAP,stderrBytes=STDERR_CAP),
                    ownedTransport=dict(stdoutBytes=STDOUT_CAP,stderrBytes=OWNED_TOTAL_CAP,sharedBytes=OWNED_TOTAL_CAP)),
                scope='standalone pinned kill/runtime, owned signal fixture, independent watchdog hardwall and actual uloop callback diagnostic from original SSH ancestry; launcher/source/global acceptance unqualified until actual evidence')
        if args.actor_disconnect_probe:
            report.update(sourceDisconnectProbeRequested=True,sourceDisconnectProbeComplete=False,disconnectQualified=False,
                scope='standalone owned SSH disconnect after exact armed prefix, conservative deadline wait and fresh closure/bookends; no SourceCapture or delivery/global acceptance')
        if args.actor_ordinary_context:report.update(ordinaryContextRequested=True,netifdContextRequested=True,netifdContextJoinRequested=True,netifdContextComplete=False,sampledProtocolIdentityQualified=False,netifdContextInputs=netifd_input_pins)
        if args.actor_p2_probe:report.update(p2CaptureRequested=True,p2CollectionComplete=False,p2Binary=p2_pin)
        if args.actor_p2_full_input:report.update(p2FullMonitorInputRequested=True,p2FullMonitorInputComplete=False,
            p2FullMonitorInputScope='owned P2 receive bytes from birth; no source/delivery/global qualification')
        if args.actor_finite_delivery:report.update(finiteDeliveryRequested=True,finiteCandidateComplete=False,candidateDeliveryDrop=None)
        if args.actor_selected_socket_ledger:report.update(selectedSocketLedgerRequested=True,selectedSocketLedgerQualified=False,
            selectedSocketNativeProfile=selected_native,selectedSocketNativeProfileQualified=False)
        def receiver_guard():
            if selected_native is not None:
                for key,pin in selected_native.items():
                    if read_file(pin['path'],8<<20)[1]!=pin:raise ValueError('selected native '+key+' closing drift')
            if netifd_inputs is not None and [value[1] for value in context_inputs(*netifd_inputs)]!=netifd_input_pins:
                raise ValueError('context local input closing drift')
            if p2_path is not None and read_file(p2_path,p2.STDOUT_CAP)[1]!=p2_pin:
                raise ValueError('P2 local binary closing drift')
            if netifd_inputs is not None:report['netifdContextInputsUnchanged']=True
            if args.actor_all_receivers:
                current,pin=receiver_source()
                if current!=receiver_root or pin!=receiver_pin or source_hashes()!=report['toolHashes']:
                    raise ValueError('all receivers source/manifest closing drift')
        if args.plan:
            from notify_ordinary_owner import HOTPLUG_PATHS
            report.update(planReady=True,applied=False,fixtureNames=['bmg01_%03d'%i for i in range(1,6)],
                bridge='bm-n1g',hotplugBodyPaths=HOTPLUG_PATHS,
                pending='fresh leased idle preflight, exact three-body review, native guest compile, ordinary actor and ordered cleanup required')
            if args.actor_subscriber_census:
                report['pending']='fresh leased five-process/config/console/backup preflight, exact ubusd PID/binary reader and closing bookends required; no guest staging'
            if args.actor_signal_probe:
                report.pop('fixtureNames',None);report.pop('bridge',None)
                report['pending']='fresh leased read-only five-process/config/console/backup preflight, actual guest direct/trampoline uloop probe and closing fences required; no staging'
            if args.actor_netifd_context:
                report.pop('fixtureNames',None);report.pop('bridge',None)
                report['pending']='fresh leased five-process/config/console/backup preflight; discovery and unchanged source census; exact local ELF pair; context hard remote2s/local5s; closing bookends; no staging'
                if [value[1] for value in context_inputs(*netifd_inputs)]!=netifd_input_pins:
                    raise ValueError('netifd context local plan input drift')
                report['netifdContextInputsUnchanged']=True
            if args.actor_timeout_probe:
                report.pop('fixtureNames',None);report.pop('bridge',None)
                report['pending']='fresh leased five-process/config/source/console/backup preflight, pinned kill/runtime metadata, actual owned signal fixture/watchdog/wall/callback/closure and matching closing fences required; no staging or SourceCapture patch'
            if args.actor_disconnect_probe:report['pending']+='; explicit owned local SSH disconnect only after strict live armed prefix, wait through guest17s and fresh full nonce/epoch closure required'
            if args.actor_all_receivers:
                report['pending']='fresh reviewed audit and leased idle preflight; exact three-hook native guest compile/prepare before actor baseline, all-window cohort/joint budget and normal hook restoration required'
                receiver_guard()
                try:
                    vm.save();receiver_guard()
                except (Exception,KeyboardInterrupt) as error:
                    report.update(planReady=False,publicationError=type(error).__name__+': '+str(error))
                    if (out/'result.json').exists():os.replace(out/'result.json',out/'unclosed-result.json')
                    try:vm.save()
                    except Exception as publication:report['publicationRecoveryError']=str(publication)
                    return 1
                return 0
            vm.save();return 0
        from notify_ordinary_owner import run_owner
        owner_options={}
        scale_context=(loaded,wire_pin) if args.actor_scale else None
        if scale_context is not None:
            report['targetContext']=actor_target.document()
            owner_options['scale']=scale_context
        if args.actor_subscriber_census:owner_options['subscriber_census']=True
        if args.actor_signal_probe:owner_options['signal_probe']=True
        if args.actor_timeout_probe:owner_options['timeout_probe']=True
        if args.actor_disconnect_probe:owner_options['disconnect_probe']=True
        if args.actor_netifd_context:owner_options['netifd_context']=netifd_inputs
        if args.actor_netifd_context_join:owner_options['netifd_context_join']=True
        if source_tracer is not None:
            from notify_ordinary_capture import OrdinaryCapture
            def ordinary_factory(current):
                if selected_native is not None:
                    receiver_guard();current.row['selectedSocketNativeProfile']={name:{key:pin[key] for key in ('path','bytes','sha256')} for name,pin in selected_native.items()};current.vm.save();receiver_guard()
                return OrdinaryCapture(current,source_tracer,**({'fork_diagnostic':True} if args.actor_source_forks else {}),
                    **({'selected_socket_ledger':True} if args.actor_selected_socket_ledger else {}))
            owner_options['collector_factory']=ordinary_factory
        if p2_path is not None:
            from notify_p2_capture import OrdinaryP2Capture, pre_apply_capability
            inner_factory=owner_options['collector_factory']
            owner_options['collector_factory']=lambda current:OrdinaryP2Capture(current,p2_path,inner_factory=inner_factory,
                **({'tracer_path':source_tracer} if args.actor_p2_full_input else {}))
        owner=None
        with target_lock(profile) as lease:
            try:
                if args.actor_all_receivers:
                    from notify_ordinary_receivers import run_with_receivers
                    receiver_guard()
                    owner=run_with_receivers(vm,lease,source=receiver_root,manifest_sha=receiver_pin['sha256'],
                        audit=audit,audit_pin=audit_pin,inner_factory=owner_options.get('collector_factory'),scale=scale_context,
                        **({'pre_apply':pre_apply_capability} if p2_path is not None else {}),
                        **({'ordinary_context':netifd_inputs} if args.actor_ordinary_context else {}))
                else:
                    owner=run_owner(vm,lease,audit=audit,audit_pin=audit_pin,preflight_only=args.actor_preflight,inspect_kit=args.actor_inspect_kit,**owner_options)
            except (Exception,KeyboardInterrupt) as error:
                report['error']=type(error).__name__+': '+str(error)
            finally:
                row=report.get('ordinaryActor',{})
                if not report.get('error') and type(row.get('error')) is str and row['error']:
                    report['error']=row['error']
                report['complete']=bool(owner is not None and row.get('complete') is True and not report.get('error'))
                report['actorQualified']=bool(report['complete'] and not args.actor_preflight and row.get('protocol',{}).get('complete') is True)
                report['collectionComplete']=bool(report['actorQualified'] and row.get('collector',{}).get('complete') is True)
                if args.actor_subscriber_census:
                    census=row.get('subscriberCensus',{})
                    report['subscriberCensusComplete']=bool(report['complete'] and census.get('complete') is True
                        and census.get('censusComplete') is True and census.get('censored') is False)
                    report['collectionComplete']=report['subscriberCensusComplete']
                    report['complete']=bool(report['complete'] and report['collectionComplete'])
                    if not report['complete'] and census:
                        census.update(complete=False,censusComplete=False,censored=True)
                if source_tracer is not None:
                    composite=row.get('ordinaryCapture',{})
                    report['sourceCollectionComplete']=bool(report['actorQualified'] and composite.get('complete') is True
                        and composite.get('collectionComplete') is True and composite.get('cleanup',{}).get('complete') is True)
                    report['collectionComplete']=report['sourceCollectionComplete']
                    report['complete']=bool(report['complete'] and report['collectionComplete'])
                    report['actorQualified']=bool(report['actorQualified'] and report['complete'])
                if args.actor_signal_probe:
                    probe=row.get('sourceSignalProbe',{})
                    report['sourceSignalProbeComplete']=bool(report['complete'] and probe.get('complete') is True
                        and probe.get('collectionComplete') is True and probe.get('trampolineQualified') is True)
                    report['collectionComplete']=report['sourceSignalProbeComplete']
                    report['complete']=bool(report['complete'] and report['sourceSignalProbeComplete'])
                    if not report['complete']:
                        row['complete']=False
                        if probe:probe.update(complete=False,trampolineQualified=False)
                if args.actor_netifd_context:
                    current=row.get('netifdContext',{})
                    report['netifdContextComplete']=bool(report['complete'] and current.get('complete') is True
                        and current.get('collectionComplete') is True and current.get('contextComplete') is True
                        and current.get('censored') is False)
                    if args.actor_netifd_context_join:
                        report['sampledProtocolIdentityQualified']=bool(report['netifdContextComplete']
                            and current.get('sampledProtocolIdentityQualified') is True
                            and current.get('decoded',{}).get('sampledProtocolIdentityQualified') is True)
                        report['netifdContextComplete']=bool(report['netifdContextComplete'] and report['sampledProtocolIdentityQualified'])
                    report['collectionComplete']=report['netifdContextComplete']
                    report['complete']=bool(report['complete'] and report['collectionComplete'])
                    if not report['complete']:
                        row['complete']=False
                        if current:current.update(complete=False,collectionComplete=False,contextComplete=False,censored=True)
                        if args.actor_netifd_context_join:
                            from notify_ordinary_owner import demote_context_join
                            demote_context_join(row);report['sampledProtocolIdentityQualified']=False
                if args.actor_timeout_probe:
                    probe=row.get('sourceTimeoutProbe',{})
                    report['sourceTimeoutCollectionComplete']=bool(probe.get('collectionComplete') is True
                        and row.get('cleanup',{}).get('complete') is True and row.get('restored') is True and not report.get('error'))
                    report['collectionComplete']=report['sourceTimeoutCollectionComplete']
                    legs=probe.get('legs',[])
                    kinds=('capability','fixture','hardwall','timeout')
                    if args.actor_disconnect_probe:kinds+=('disconnect',)
                    by_kind={}
                    if (type(legs) is list and len(legs)==len(kinds) and all(type(leg) is dict for leg in legs)
                        and sorted(leg.get('kind') for leg in legs if type(leg.get('kind')) is str)==sorted(kinds)):
                        by_kind={leg['kind']:leg for leg in legs}
                    joined=bool(len(by_kind)==len(kinds) and all(leg.get('complete') is True for leg in by_kind.values())
                        and by_kind['capability'].get('inventoryComplete') is True
                        and all(type(by_kind[kind].get('proof')) is dict and by_kind[kind]['proof'].get(key) is True
                            for kind,key in (('fixture','killQualified'),('hardwall','hardWallObserved'),('timeout','callbacksQualified'))))
                    if args.actor_disconnect_probe:
                        joined=bool(joined and by_kind.get('disconnect',{}).get('processesClosed') is True
                            and type(by_kind.get('disconnect',{}).get('proof')) is dict
                            and by_kind['disconnect']['proof'].get('prefixQualified') is True
                            and by_kind['disconnect']['proof'].get('disconnectQualified') is True and probe.get('disconnectQualified') is True)
                    report['sourceTimeoutProbeComplete']=bool(report['complete'] and report['sourceTimeoutCollectionComplete'] and probe.get('complete') is True
                        and probe.get('collectionComplete') is True and probe.get('launcherQualified') is True and joined)
                    report['launcherQualified']=report['sourceTimeoutProbeComplete']
                    report['complete']=bool(report['complete'] and report['sourceTimeoutProbeComplete'])
                    report['capabilityQualified']=report['sourceTimeoutProbeComplete']
                    report['hardWallQualified']=report['sourceTimeoutProbeComplete']
                    report['callbacksQualified']=report['sourceTimeoutProbeComplete']
                    if args.actor_disconnect_probe:
                        report['sourceDisconnectProbeComplete']=report['disconnectQualified']=report['sourceTimeoutProbeComplete']
                    if not report['complete']:
                        row['complete']=False
                        if probe:probe.update(complete=False,launcherQualified=False)
                        if args.actor_disconnect_probe:probe['disconnectQualified']=False
                if args.actor_all_receivers:
                    receivers=row.get('threeReceiverCapture',{})
                    lifecycle=report.get('ordinaryReceivers',{})
                    report['receiverNormalUndoComplete']=bool(report['complete'] and row.get('restored') is True
                        and row.get('cleanup',{}).get('complete') is True and lifecycle.get('complete') is True
                        and lifecycle.get('restored') is True and lifecycle.get('namespaceClosed') is True
                        and lifecycle.get('sourceInputsUnchanged') is True and lifecycle.get('closingRaw',{}).get('complete') is True
                        and lifecycle.get('watchdog',{}).get('stopped') is True and lifecycle.get('watchdog',{}).get('disarmed') is True)
                    report['receiverCollectionComplete']=bool(report['actorQualified'] and report['receiverNormalUndoComplete']
                        and receivers.get('complete') is True and receivers.get('collectionComplete') is True
                        and receivers.get('censored') is False and receivers.get('ownedChildClosed') is True
                        and receivers.get('collectorWindowCoveredUp') is True and receivers.get('jointRaw',{}).get('complete') is True)
                    report['receiverCohortComplete']=bool(report['receiverCollectionComplete']
                        and set(receivers.get('receivers',{}).get('selectedCohort',{}))=={'agent','pppoe','wanbind'})
                    report['collectionComplete']=bool(report['collectionComplete'] and report['receiverCollectionComplete'] and report['receiverCohortComplete'])
                    report['complete']=bool(report['complete'] and report['collectionComplete'])
                    report['actorQualified']=bool(report['actorQualified'] and report['complete'])
                if args.actor_ordinary_context:
                    context=row.get('netifdContext',{})
                    report['netifdContextComplete']=bool(report['complete'] and context.get('ordinaryPreparation') is True and context.get('complete') is True and context.get('contextComplete') is True and context.get('sampledProtocolIdentityQualified') is True)
                    report['sampledProtocolIdentityQualified']=report['netifdContextComplete']
                    report['complete']=bool(report['complete'] and report['netifdContextComplete'])
                if p2_path is not None:
                    p2row=row.get('p2Capture',{})
                    report['p2CollectionComplete']=bool(report['complete'] and p2row.get('complete') is True and p2row.get('collectionComplete') is True and p2row.get('cleanup',{}).get('complete') is True and p2row.get('jointRaw',{}).get('complete') is True)
                    report['complete']=bool(report['complete'] and report['p2CollectionComplete'])
                    if args.actor_p2_full_input:
                        report['p2FullMonitorInputComplete']=bool(report['p2CollectionComplete'] and p2row.get('fullMonitorInputComplete') is True and p2row.get('monitorInputCensored') is False)
                        report['complete']=bool(report['complete'] and report['p2FullMonitorInputComplete'])
                if args.actor_finite_delivery and report['complete']:
                    from notify_composition import replay_closed
                    try:
                        proof=replay_closed(owner)
                        report.update(finiteCandidateComplete=proof.get('finiteCandidateComplete') is True,candidateDeliveryDrop=proof.get('candidateDeliveryDrop'))
                        report['complete']=bool(report['complete'] and proof.get('complete') is True)
                    except (Exception,KeyboardInterrupt) as error:report.update(complete=False,compositionError=type(error).__name__+': '+str(error))
                if args.actor_finite_delivery:
                    report['actorQualified']=bool(report['actorQualified'] and report['complete'])
                    report['collectionComplete']=bool(report['collectionComplete'] and report['complete'])
                report['measurementComplete']=False
                report['applied']=row.get('applied',False)
                if args.actor_selected_socket_ledger and not report['complete'] and row.get('finiteDelivery'):
                    from notify_composition import demote_selected_report
                    demote_selected_report(owner,row['finiteDelivery'],'CLI normal collection incomplete')
                try:
                    if owner is not None:owner.guard()
                    receiver_guard()
                    if args.actor_all_receivers and owner is not None:
                        if owner.collector is not None:owner.collector.lifecycle.guard()
                        elif report['complete']:raise ValueError('complete receiver collector missing')
                    vm.save()
                    if owner is not None:owner.guard()
                    receiver_guard()
                    if args.actor_all_receivers and owner is not None:
                        if owner.collector is not None:owner.collector.lifecycle.guard()
                        elif report['complete']:raise ValueError('complete receiver collector missing')
                    if args.actor_selected_socket_ledger:
                        from notify_composition import attach_selected_publication, verify_selected_report
                        selected=row.get('finiteDelivery',{})
                        if report['complete'] and selected.get('selectedDeliveryMetricQualified') is True:
                            attach_selected_publication(owner,selected)
                            vm.save()
                            owner.guard();receiver_guard();owner.collector.lifecycle.guard()
                            verify_selected_report(owner,selected)
                except (Exception,KeyboardInterrupt) as error:
                    report.update(complete=False,actorQualified=False,collectionComplete=False,publicationError=type(error).__name__+': '+str(error))
                    if args.actor_netifd_context or args.actor_ordinary_context:
                        from notify_ordinary_owner import demote_context_join
                        report.update(netifdContextComplete=False,sampledProtocolIdentityQualified=False)
                        if row.get('netifdContext'):row['netifdContext'].update(complete=False,collectionComplete=False,contextComplete=False,censored=True)
                        demote_context_join(row)
                    if args.actor_signal_probe:
                        report['sourceSignalProbeComplete']=False
                        if row.get('sourceSignalProbe'):row['sourceSignalProbe'].update(complete=False,collectionComplete=False,trampolineQualified=False)
                    if args.actor_timeout_probe:
                        report.update(sourceTimeoutProbeComplete=False,sourceTimeoutCollectionComplete=False,launcherQualified=False,
                            capabilityQualified=False,hardWallQualified=False,callbacksQualified=False)
                        if row.get('sourceTimeoutProbe'):row['sourceTimeoutProbe'].update(complete=False,collectionComplete=False,launcherQualified=False)
                        if args.actor_disconnect_probe:
                            report.update(sourceDisconnectProbeComplete=False,disconnectQualified=False)
                            row.setdefault('sourceTimeoutProbe',{})['disconnectQualified']=False
                    if args.actor_p2_probe:
                        report['p2CollectionComplete']=False
                        if row.get('p2Capture'):row['p2Capture'].update(complete=False,collectionComplete=False,censored=True)
                        if args.actor_p2_full_input:
                            report['p2FullMonitorInputComplete']=False
                            if row.get('p2Capture'):row['p2Capture'].update(fullMonitorInputComplete=False,monitorInputCensored=True)
                    if args.actor_finite_delivery:
                        report.update(finiteCandidateComplete=False,candidateDeliveryDrop=None)
                        if row.get('finiteDelivery'):
                            if args.actor_selected_socket_ledger:
                                from notify_composition import demote_selected_report
                                demote_selected_report(owner,row['finiteDelivery'],'CLI final publication failed: '+str(error))
                            else:row['finiteDelivery'].update(complete=False,finiteCandidateComplete=False,candidateDeliveryDrop=None,censored=True)
                    if args.actor_subscriber_census:
                        report['subscriberCensusComplete']=False
                        if row.get('subscriberCensus'):row['subscriberCensus'].update(complete=False,censusComplete=False,censored=True)
                    if source_tracer is not None:
                        report['sourceCollectionComplete']=False
                        if row.get('ordinaryCapture'):
                            row['ordinaryCapture'].update(complete=False,collectionComplete=False,censored=True)
                    if args.actor_all_receivers:
                        report.update(receiverCollectionComplete=False,receiverCohortComplete=False,receiverNormalUndoComplete=False)
                        for item in (row.get('threeReceiverCapture'),report.get('ordinaryReceivers')):
                            if item:item.update(complete=False,collectionComplete=False,censored=True)
                    if row:
                        row['complete']=False
                        if row.get('protocol'):row['protocol']['complete']=False
                    if (out/'result.json').exists():os.replace(out/'result.json',out/'unclosed-result.json')
                    try:vm.save()
                    except Exception as publication:report['publicationRecoveryError']=str(publication)
        summary_keys=('complete','preflightOnly','actorQualified','collectionComplete','measurementComplete','error','publicationError')
        if source_tracer is not None:summary_keys+=('sourceCollectionComplete','sourceComplete','acceptance','peerSocketQualified','exclusiveWriterQualified')
        if args.actor_subscriber_census:summary_keys+=('subscriberCensusComplete','sourceComplete','acceptance','peerSocketQualified','exclusiveWriterQualified')
        if args.actor_all_receivers:summary_keys+=('receiverCollectionComplete','receiverCohortComplete','receiverNormalUndoComplete','sourceComplete','acceptance','globalNotifyAccepted')
        if args.actor_signal_probe:summary_keys+=('sourceSignalProbeComplete','sourceComplete','acceptance')
        if args.actor_timeout_probe:summary_keys+=('sourceTimeoutProbeComplete','sourceTimeoutCollectionComplete','launcherQualified','sourceComplete','acceptance')
        if args.actor_disconnect_probe:summary_keys+=('sourceDisconnectProbeComplete','disconnectQualified')
        if args.actor_netifd_context or args.actor_ordinary_context:summary_keys+=('netifdContextComplete','sourceComplete','acceptance','peerSocketQualified','exclusiveWriterQualified')
        if args.actor_netifd_context_join or args.actor_ordinary_context:summary_keys+=('sampledProtocolIdentityQualified',)
        if args.actor_p2_probe:summary_keys+=('p2CollectionComplete',)
        if args.actor_finite_delivery:summary_keys+=('finiteCandidateComplete','candidateDeliveryDrop')
        print(json.dumps({key:report.get(key) for key in summary_keys}))
        return 0 if report['complete'] else 1
    if args.mode=='backlog':
        named_metrics.demote(report)
        report.update(case='sampled-ubusd-client-queues',target=profile['name'],ssh=profile['host']+':'+str(profile['port']),
            globalNotifyAccepted=False,current500Wan1000LanAccepted=False,
            measurementScope='sampled-ubusd-all-client-txq-bytes',queueProbe=queue_pin,
            scope='sampled sum of all ubusd client txq_len in bytes; not atomic/continuous peak or kernel queues; deliveryDrop unknown')
        if args.plan:
            from sampled_ubusd_queue import PROBE_SHA256, UBUSD_SHA256, LAYOUT
            report.update(planReady=True,applied=False,samples=args.queue_samples,intervalMs=args.queue_interval_ms,
                exactProbeSha256=PROBE_SHA256,exactUbusdSha256=UBUSD_SHA256,layout=LAYOUT,
                pending='live identity, lock, exact runtime/source and owned helper cleanup required')
            vm.save();return 0
        from sampled_ubusd_queue import QueueWindow
        window=None
        with target_lock(profile) as lease, named_metrics.publication_saves(vm) as saves:
            try:
                window=QueueWindow(vm,lease,args.queue_probe,samples=args.queue_samples,interval_ms=args.queue_interval_ms)
                window.collect()
                report['collectionComplete']=True
            except (Exception,KeyboardInterrupt) as error:
                report['error']=type(error).__name__+': '+str(error)
            finally:
                if window is not None:
                    try:window.close()
                    except (Exception,KeyboardInterrupt) as error:report['cleanupError']=type(error).__name__+': '+str(error)
                report['complete']=(window is not None and window.row['complete'] is True
                    and not any(report.get(key) for key in ('error','cleanupError')))
                report['measurementComplete']=report['complete']
                publication=None
                try:
                    if window is not None:window.guard()
                    if report['complete'] and named_metrics.real_window(window):
                        publication=named_metrics.prepare_backlog(window)
                        named_metrics.attach_backlog(report,publication)
                    vm.save()
                    if window is not None:window.guard()
                    if publication is not None:named_metrics.verify_backlog(publication)
                except (Exception,KeyboardInterrupt) as error:
                    saves.restore()
                    report.update(complete=False,measurementComplete=False,publicationError=type(error).__name__+': '+str(error))
                    named_metrics.demote(report,'publication failed: '+type(error).__name__+': '+str(error))
                    # Remove our exact final from the latest-result path first.
                    # Capture includes indirect ownership/check saves. An unknown
                    # final or temporary never permits a recovery write.
                    try:
                        report['publicationUnclosedFinal']=saves.quarantine_final()
                        report['publicationTemporaryPrefix']=named_metrics.preserve_failed_temporary(out,saves.expected)
                    except (Exception,KeyboardInterrupt) as retention:
                        report['publicationRetentionError']=type(retention).__name__+': '+str(retention)
                        raise retention from error
                    try:vm.save()
                    except Exception as publication:report['publicationRecoveryError']=str(publication)
        print(json.dumps({key:report.get(key) for key in ('complete','collectionComplete','measurementComplete','globalNotifyAccepted','error','cleanupError')}))
        return 0 if report['complete'] else 1
    if args.plan:
        report.update(planReady=True,applied=False,
            controlledLeg='existing one-cycle reconnect with same-process collector before down/up; bounded10s subset only',
            pending='real ucode syntax/resource/projection calibration, whole gate and current target fences required')
        vm.save();return 0
    observer=None; created=False; baseline_host=baseline_vm=None;guard=None
    with target_lock(profile) as lease:
        try:
            root=scale_profile(profile);baseline_host=host_identity();baseline_vm=vm_boot.capture(root)
            vm.ownership()
            guard=None
            if loaded is not None:
                from peer_profile import PeerProfileGuard
                guard=PeerProfileGuard(vm,loaded,lease);report['peerBefore']=guard.verify('notify-before')
            observer=NotifyCapture(profile,lease,guard=guard,seconds=args.seconds)
            if args.mode=='reconnect':
                reconnect=runpy.run_path(str(RIG/'reconnect-window.py'))['main']
                code=reconnect(['--profile',args.profile,'--out',str(out/'reconnect'),'--wire-clients',args.wire_clients,
                    '--section',args.section,'--wan','500','--lan','1000','--cycles','1','--maintenance'],
                    lock_descriptor=lease,notify_observer=observer)
                body,pin=read_file(out/'reconnect/result.json');child=decode(body)
                report['reconnect']=dict(pin=pin,exit=code,complete=child.get('complete') is True,
                    restored=child.get('restored') is True,functionalRecoveryComplete=child.get('functionalRecoveryComplete'))
                if code!=0 or child.get('complete') is not True:raise ValueError('controlled reconnect remains failed')
            else:
                vm.run('notify-prepare','umask 077; mkdir '+vm.remote);created=True
                primary=None
                try:observer.arm(vm,'notify-passive')
                except (Exception,KeyboardInterrupt) as error:
                    primary=error;raise
                finally:
                    try:observer.finish(vm,'notify-passive')
                    except (Exception,KeyboardInterrupt) as error:
                        if primary is None:raise
                        primary.add_note('notify finish: '+str(error))
            report['collectionComplete']=observer.row is not None and observer.row.get('complete') is True
        except (Exception,KeyboardInterrupt) as error:
            report['error']=type(error).__name__+': '+str(error)
        finally:
            try:
                if created:vm.run('notify-kit-cleanup','rmdir '+vm.remote,timeout=20)
            except (Exception,KeyboardInterrupt) as error:report['cleanupError']=str(error)
            try:
                if baseline_host is not None:
                    report['hostQemuUnchanged']=(host_identity()==baseline_host and vm_boot.capture(scale_profile(profile))==baseline_vm)
                report['sourceInputsUnchanged']=(source_hashes()==report['toolHashes'] and fingerprint(args.profile)==report['profileSha256']
                    and (wire_pin is None or read_file(args.wire_clients)[1]==wire_pin))
                if loaded is not None:report['peerAfter']=guard.verify('notify-after')
            except (Exception,KeyboardInterrupt) as error:report['provenanceError']=str(error)
            report['complete']=(report['collectionComplete'] and report.get('hostQemuUnchanged') is True
                and report.get('sourceInputsUnchanged') is True and not any(report.get(k) for k in ('error','cleanupError','provenanceError')))
            try:vm.save()
            except Exception as error:
                report.update(complete=False,publicationError=type(error).__name__+': '+str(error))
    print(json.dumps({key:report.get(key) for key in ('complete','collectionComplete','measurementComplete','error')}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
