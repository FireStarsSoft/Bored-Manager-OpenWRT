#!/usr/bin/env python3
"""Apply, exercise and restore one private topology on bm-scale-s500 :2222.

The short window proves configuration, DHCP, kernel and client forwarding.
Optional bounded measurements report their actual distinct-pass coverage;
neither mode certifies network restart or 24-hour endurance.
"""
import argparse
import contextlib
import datetime as dt
import json
import math
import os
import pathlib
import re
import runpy
import shlex
import subprocess
import sys
import time

from cold_boot import restored_proof, sticky_proof
from daemon_recovery import identities as daemon_identities
from mapping_policy import state_context, strict_context
from flow_batch import run_batch as original_run_batch
from host_topology import HostTopology
from lab_session import LabSession, digest
from load_topology import load_plan
from measurement_quality import process_identity
from peer_state import read_peer_state
from pass_capture import PassCapture, diagnostic_budget
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute as original_execute, fingerprint, save_json, source_hashes, target_lock, verify_target_lock
from scale_state import ReferenceState
from topology_clients import TopologyClients
from topology_phase_budget import Phase, lifecycle_budget, active_phase, reset_phase, command_timeout, FLOW_BATCH_RESERVE_SECONDS
from topology_state import TopologyState
from topology_switch import PACKAGES, switch_script
from topology_owned_boot import (TopologyOwnedBoot, OriginalPeerIdentityGuard, OriginalPeerMeasurementOwner,
    owned_boot_ready, recovery_identity, verify_recovery_generation)

def execute(argv, output, error_output, timeout, mode, role, cwd=None, *, on_start=None):
    # Direct DHCP/reference subprocesses must consume the active phase too.
    return original_execute(argv,output,error_output,command_timeout(timeout),mode,role,cwd=cwd,on_start=on_start)


def normal_restore_dhcp(mode, profile, captured, out, lock, legacy, vm):
    """One preselected normal-restore acquisition; never a failure fallback.

    The existing before-boot capture grants only old address hints. The
    cached producer must obtain all new ACKs on the restored guest boot.
    """
    if mode=='renew':return legacy('renew',captured,'dhcp-original-renew',lock)
    if type(mode) is not str or mode!='cached-acquire':raise ValueError('unknown normal restore DHCP mode')
    captured=pathlib.Path(captured);out=pathlib.Path(out);wanted=fingerprint(captured)
    destination=out/'dhcp-original-acquire.json'
    argv=[sys.executable,'-B',str(RIG/'dhcp-wire-vm.py'),'--identity',profile['identity'],
        '--known-hosts',profile['knownHosts'],'--clients','1000','--rate','40','--window','4',
        '--cached-addresses',str(captured),'--cached-addresses-sha256',wanted,
        '--wait-expected-cached-offer','--output',str(destination)]
    code=execute(argv,out/'dhcp-original-acquire.stdout',out/'dhcp-original-acquire.stderr',
        1800,'maintenance','scale')
    raw=destination.read_bytes();value=json.loads(raw);cached=value.get('cachedAddresses',{})
    valid=(
        type(code) is int and code==0 and value.get('complete') is True and 'error' not in value
        and all(type(value.get(k)) is int and value[k]==1000 for k in ('requested','acknowledged','newAcknowledged'))
        and type(value.get('reusedAcknowledged')) is int and value['reusedAcknowledged']==0
        and all(value.get(k) is True for k in ('configUnchanged','bootUnchanged','inputUnchanged','sourceUnchanged'))
        and type(cached) is dict and cached.get('path')==str(captured.resolve()) and cached.get('sha256')==wanted
        and cached.get('waitExpectedOffer') is True and fingerprint(captured)==wanted)
    vm.report['originalRestoreDHCPAcquisition']=dict(mode=mode,nativeExit=code,validated=valid,
        input=dict(path=str(captured),sha256=wanted),output=dict(path=str(destination),bytes=len(raw),sha256=digest(raw)),
        observed={k:value.get(k) for k in ('complete','requested','acknowledged','newAcknowledged','reusedAcknowledged',
            'guestBootId','configUnchanged','bootUnchanged','inputUnchanged','sourceUnchanged')},
        scope='Selected DHCP leaf only; full current leases/kernel/traffic/source/normal closing remain required')
    vm.check('planned original cached acquisition has1000 fresh exact ACKs',valid)
    return destination


def run_batch(*args, **kwargs):
    # Reserve the selected whole-flow policy. ContextVars are not propagated to
    # worker threads; the original300s/25s/socket/drain limits stay unchanged.
    phase=active_phase()
    if phase is not None:phase.admit(FLOW_BATCH_RESERVE_SECONDS)
    result=original_run_batch(*args,**kwargs)
    if phase is not None:phase.remaining()
    return result


DHCP_BOOT=runpy.run_path(str(RIG/'dhcp-boot-vm.py'))['main']
MODULES=runpy.run_path(str(RIG/'check-network-reconcile-vm.py'))['module_bundle']
MEASURE=runpy.run_path(str(RIG/'measure-topology-vm.py'))['main']
DAEMON_PROFILE=runpy.run_path(str(RIG/'profile-daemon-vm.py'))
MEASUREMENT_SCOPE=runpy.run_path(str(RIG/'backend-window.py'))['measurement_process_scope']
PREPARATION_SCOPE=MEASUREMENT_SCOPE
MEASUREMENT_READY=runpy.run_path(str(RIG/'backend-window.py'))['inprocess_deadline_ready']
PEER_ROLLBACK=runpy.run_path(str(RIG/'host-peer.py'))['main']
CANDIDATE_FIREWALL=runpy.run_path(str(RIG/'host-bridge-firewall.py'))


def prepared(directory):
    directory=pathlib.Path(directory).resolve();result=json.loads((directory/'result.json').read_text())
    plan=load_plan(directory/'topology.json')
    if (result.get('complete') is not True or result.get('inputsUnchanged') is not True
            or result.get('variant')!=plan['variant'] or result.get('modules')!=MODULES()[1]
            or set(result.get('candidateHashes',{}))!=set(PACKAGES)):
        raise ValueError('successful preparation matching current product sources required')
    for name in PACKAGES:
        if fingerprint(directory/'config'/name)!=result['candidateHashes'][name]:raise ValueError('prepared config changed')
    return plan,result


def reference_forwarding_plan(profile, proof, directory):
    # The enclosing controller already requires --maintenance and holds the
    # target lock. Pass that scope through to the same guarded case planner.
    return plan_case('forwarding', profile,
                     dict(lan=1000, wan=500, wire_clients=str(proof), maintenance=True),
                     directory/'raw.json')


def reference_host_oracle(profile, proof, directory, lock, vm, guard, whole_deadline, report, *, lifecycle_budget=None):
    """Fresh existing fixtures and exact reference permits for this oracle only."""
    firewall = CANDIDATE_FIREWALL
    options = {} if lifecycle_budget is None else dict(lifecycle_budget=lifecycle_budget)
    deadline = firewall['reference_deadline'](whole_deadline, **options)
    guard('reference-fixture-before')
    directory.mkdir()
    fixture = directory/'reference-fixture'; fixture.mkdir(mode=0o700)
    spec = plan_case('forwarding', profile,
        dict(lan=1000, wan=500, wire_clients=str(proof), maintenance=True,
             prepare_only=True, existing_clients_only=True), fixture/'raw.json')
    code = execute(spec['argv'], fixture/'stdout.log', fixture/'stderr.log',
                   min(180, spec['timeoutSeconds']), 'maintenance', 'scale')
    preparation = json.loads((fixture/'raw.json').read_text())
    vm.check(directory.name+' current1000 traffic-free fixtures',
        code == 0 and preparation.get('task') == 'TCP/UDP fixture preparation'
        and preparation.get('complete') is True and preparation.get('prepared') is True
        and preparation.get('trafficAttempted') is False)
    guard('reference-fixture-after')
    window = firewall['ReferenceBridgeWindow'](profile, directory/'host-reference-permit',
        fixture/'raw.json', lock, guard, approved=True, deadline=deadline, whole_deadline=whole_deadline, **options)
    oracle_closed = True
    try:
        window.enable()
        timeout = min(window.oracle_timeout(), reference_forwarding_plan(profile, proof, directory)['timeoutSeconds'])
        spec = reference_forwarding_plan(profile, proof, directory)
        if lifecycle_budget is not None:
            spec = plan_case('forwarding',profile,dict(lan=1000,wan=500,wire_clients=str(proof),
                maintenance=True,existing_clients_only=True),directory/'raw.json')
        oracle_closed = False
        code = execute(spec['argv'], directory/'stdout.log', directory/'stderr.log',
                       timeout, 'maintenance', 'scale')
        # Normal transport returns only0/1 after its original finally. A signal,
        # timeout or exceptional closure cannot authorize a competing inverse.
        oracle_closed = type(code) is int and code in (0, 1)
        value = json.loads((directory/'raw.json').read_text())
        vm.check(directory.name+' 2000 TCP/UDP flows', code == 0 and value.get('complete') is True)
        guard('reference-oracle-after')
        return value
    finally:
        try:
            window.restore(oracle_closed=oracle_closed)
        finally:
            report.setdefault('referenceHostFirewall', {})[directory.name] = window.report
            if window.report.get('restored') is not True:
                report['referenceHostFirewallCleanupError'] = 'reference permit normal inverse incomplete'
            vm.save()


def owned_measurement(argv,samples,interval,lock,owner,check,*,original_peer=False,original_reference=None):
    """Keep unchanged sampling budget separate from bounded current bookends."""
    budget=(samples,interval,check,owner.vm.report)
    if original_peer:
        if original_reference is not None:raise ValueError('original peer measurement cannot import a staged reference')
        return MEASURE(argv,lock_descriptor=lock,original_owner=owner,phase_budget=budget)
    return MEASURE(argv,lock_descriptor=lock,owned_boot=owner,phase_budget=budget,
        **(dict(original_reference=original_reference) if original_reference is not None else {}))


class SetupDiagnosticRefused(ValueError):
    """The approved ordinary setup seam could not establish its owner boundary."""



def sticky_boundary_labels(*,owned,daemon,rounds):
    """Expected sequence from validated options, never from observed witnesses."""
    if (type(owned) is not bool or type(daemon) is not bool or type(rounds) is not int
            or not 1<=rounds<=2 or not daemon and rounds!=1 or daemon and not owned):
        raise ValueError('validated topology owner/daemon rounds required for sticky boundaries')
    labels=(['topology-sticky-before','owned-candidate-workload-before','owned-candidate-workload-after']
        if owned else ['topology-sticky-before','topology-after'])
    if daemon:
        # The shared sticky reader retains every failed attempt as incomplete;
        # only first-attempt child brackets can form a complete strict chain.
        labels+=['before-0','profile-ready-0']
        for round_number in range(1,rounds+1):
            labels+=['round-'+str(round_number)+'-before-0','round-'+str(round_number)+'-after-0']
        labels+=['restored-0']
    return labels+['topology-after-measurement','topology-pre-restore']


def daemon_attribution(args,vm,reader,clients,owner,lock,guard,source,out):
    """Diagnostic child uses this current owner and its actual client journal."""
    if owner is None:raise ValueError('daemon attribution requires current topology owner')
    current=DAEMON_PROFILE['TopologyProfileContext'](vm,reader,clients,owner,lock,guard)
    directory=out/'daemon-pass-attribution'
    argv=['--profile',args.profile,'--topology',str(source/'topology.json'),'--wire-directory',str(out),
        '--out',str(directory),'--rounds',str(args.daemon_profile_rounds),'--maintenance','--pass-attribution']
    with MEASUREMENT_SCOPE(1320,'scale'),(out/'daemon-pass-attribution.log').open('x') as stream,contextlib.redirect_stdout(stream):
        code=DAEMON_PROFILE['main'](argv,managed=current)
    result=json.loads((directory/'result.json').read_bytes())
    vm.check('owned daemon attribution closed diagnostic',code==0 and result.get('complete') is True
        and result.get('diagnosticOnly') is True and result.get('acceptance') is False
        and result.get('performanceAccepted') is False and result.get('enduranceAccepted') is False)
    current.check('daemon-profile-child-closed')
    return dict(path=str(directory/'result.json'),sha256=fingerprint(directory/'result.json'),
        complete=True,diagnosticOnly=True,acceptance=False,performanceAccepted=False,enduranceAccepted=False)


def setup_observed_owner(owner, boot, processes):
    """Use only the existing observed transition, never workload qualification."""
    if owner is None:
        raise SetupDiagnosticRefused('setup diagnostic refused: same-process topology owner missing')
    identities=daemon_identities(processes)
    if owner.current_boot != boot:owner.observe(boot)
    owner.verify('setup-observed-three-daemons',require_qualified=False)
    return identities


def tool_report_selection(requested, lifecycle):
    if type(requested) is not bool: raise ValueError('compact TOOL report flag must be boolean')
    if not requested: return {}
    if (type(lifecycle) is not dict or type(lifecycle.get('toolEvidenceBytes')) is not int
            or lifecycle['toolEvidenceBytes'] != 96 << 20):
        raise ValueError('compact TOOL report requires exact validated96MiB lifecycle')
    return dict(compactToolReport=True, toolReportEncoding='compact-one-shot')


def _main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','prepared','wire-clients','out']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--maintenance',action='store_true');parser.add_argument('--plan',action='store_true')
    parser.add_argument('--shared-host-bridge-approved',action='store_true',help='explicit temporary exact-plan MULTI/MIXED same-bridge host rules with attempted-prefix normal undo')
    parser.add_argument('--measure-samples',type=int,default=0,help='0 for a short functional round trip, otherwise20..120')
    parser.add_argument('--interval-seconds',type=int,default=32)
    parser.add_argument('--minimum-passes',type=int,default=100)
    parser.add_argument('--diagnostic-passes',action='store_true',help='bounded pass/CPU observer; excludes this run from performance acceptance')
    parser.add_argument('--setup-pass-diagnostic',action='store_true',help='explicit 120-second ordinary topology setup observer; diagnostic only')
    parser.add_argument('--daemon-pass-attribution',action='store_true',help='temporary live schema2 parent/instance phase diagnostic under this current topology owner')
    parser.add_argument('--daemon-profile-rounds',type=int,default=1)
    parser.add_argument('--reference-host-bridge-approved',action='store_true',help='explicit per-original-oracle four-rule window; fresh after-restore authority')
    parser.add_argument('--lifecycle-budget-json',help='exact derived selected phase policy from the reviewed external caller')
    parser.add_argument('--compact-tool-report',action='store_true',help='Explicit parent-only one-shot compact TOOL evidence under validated96MiB budget; legacy/default formatting unchanged')
    parser.add_argument('--reference-whole-deadline-monotonic',type=float,help='absolute caller CLOCK_MONOTONIC deadline; never renewed on phase entry')
    parser.add_argument('--original-restore-dhcp',choices=['renew','cached-acquire'],default='renew',
        help='preselected normal return path; cached acquisition uses the genuine before-boot capture, never a retry')
    parser.add_argument('--peer-profile')
    parser.add_argument('--peer-profile-sha256')
    args=parser.parse_args(argv)
    reference_lifecycle=None
    if args.lifecycle_budget_json:
        from topology_phase_budget import validated_lifecycle_budget
        try:reference_lifecycle=validated_lifecycle_budget(json.loads(args.lifecycle_budget_json))
        except (ValueError,TypeError,KeyError) as error:parser.error(str(error))
    if args.reference_host_bridge_approved:
        try:CANDIDATE_FIREWALL['reference_deadline'](args.reference_whole_deadline_monotonic,
            **({} if reference_lifecycle is None else dict(lifecycle_budget=reference_lifecycle)))
        except (ValueError,TypeError) as error:parser.error(str(error))
    elif args.reference_whole_deadline_monotonic is not None:
        parser.error('--reference-whole-deadline-monotonic requires --reference-host-bridge-approved')
    if bool(args.peer_profile)!=bool(args.peer_profile_sha256):
        parser.error('--peer-profile and --peer-profile-sha256 are required together')
    profile=load_profile(args.profile)
    if args.diagnostic_passes:
        try: diagnostic_budget(args.measure_samples,args.interval_seconds,args.minimum_passes)
        except ValueError as error: parser.error(str(error))
    if args.measure_samples and (not 20<=args.measure_samples<=120 or not 1<=args.interval_seconds<=60
                                or not 0<=args.minimum_passes<args.measure_samples):
        parser.error('bounded measurement samples/interval/pass count required')
    if profile['role']!='scale' or not args.maintenance or (not args.plan and os.geteuid()!=0):
        parser.error('isolated scale VM and --maintenance required; execution requires root')
    managed_peer=None
    mapping_context=strict_context()
    if args.peer_profile:
        from peer_profile import load_managed_profile, _mapping_context
        managed_peer=load_managed_profile(args.peer_profile,args.peer_profile_sha256,profile)
        mapping_context=_mapping_context(managed_peer['report'],managed_peer['descriptor'])
        if not args.plan:
            owned_boot_ready()
            MEASUREMENT_READY()
    source=pathlib.Path(args.prepared).resolve();plan,config=prepared(source)
    staged=plan['variant'] in ('single-50','single-250')
    if args.shared_host_bridge_approved:
        CANDIDATE_FIREWALL['candidate_bridges'](plan)
    if args.setup_pass_diagnostic and (plan['variant'] not in ('multi','mixed') or not args.measure_samples):
        parser.error('setup diagnostic requires the existing multi/mixed measured ordinary topology owner')
    if args.daemon_pass_attribution and (plan['variant'] not in ('multi','mixed') or not args.measure_samples or not 1<=args.daemon_profile_rounds<=2):
        parser.error('daemon attribution requires measured MULTI/MIXED current owner and1..2 rounds')
    if not args.daemon_pass_attribution and args.daemon_profile_rounds!=1:parser.error('daemon rounds require explicit attribution')
    if staged and managed_peer is None:
        parser.error('staged workload requires a pinned CLOSED managed peer and owned boot controller')
    original_peer_mode = managed_peer is None and bool(args.measure_samples) and plan['variant'] in ('multi','mixed')
    if original_peer_mode and not args.plan:
        owned_boot_ready();MEASUREMENT_READY()
    lifecycle=None
    if args.lifecycle_budget_json:
        expected=lifecycle_budget(plan['variant'],dict(mode='setup-diagnostic' if args.setup_pass_diagnostic else 'strict',
            samples=args.measure_samples,intervalSeconds=args.interval_seconds,minimumPasses=args.minimum_passes))
        if not original_peer_mode or args.diagnostic_passes or args.daemon_pass_attribution or json.loads(args.lifecycle_budget_json)!=expected:
            parser.error('exact original-peer derived lifecycle budget required')
        lifecycle=expected
    if args.original_restore_dhcp=='cached-acquire' and (not original_peer_mode or lifecycle is None or not args.reference_host_bridge_approved):
        parser.error('planned cached normal return requires original-peer measured topology, exact lifecycle and reference owner approval')
    if args.compact_tool_report and args.plan:parser.error('compact TOOL report selects actual parent publication; plan keeps its original format')
    report_mode=tool_report_selection(args.compact_tool_report,lifecycle)
    wire=pathlib.Path(args.wire_clients).resolve();out=pathlib.Path(args.out).resolve()
    if not wire.is_file() or out.is_relative_to(RIG.parent):parser.error('private evidence and actual DHCP proof required')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,case='topology-window',complete=False,qualified=False,target=profile['name'],ssh='127.0.0.1:2222',
        variant=plan['variant'],startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),toolHashes=source_hashes(),
        preparedSha256=fingerprint(source/'result.json'),profileSha256=fingerprint(args.profile),wireSha256=fingerprint(wire),
        topologySha256=fingerprint(source/'topology.json'),preparedConfigHashes=config['candidateHashes'],
        requestedLoad=plan['expected'],functionalComplete=False,restored=False,applied=False,diagnosticOnly=args.diagnostic_passes or args.setup_pass_diagnostic or args.daemon_pass_attribution,
        originalRestoreDHCP=args.original_restore_dhcp,
        setupDiagnosticRequested=args.setup_pass_diagnostic,calibrated=False,performanceAccepted=False,enduranceAccepted=False,
        measurementRequest=(dict(samples=args.measure_samples, intervalSeconds=args.interval_seconds,
                                 minimumPasses=args.minimum_passes) if args.measure_samples else None),
        qualification=('functional round trip with bounded measurements; actual pass coverage is in measurement summary; not network restart or endurance'
                       if args.measure_samples else 'short whole-router functional window; not 100-pass performance, network restart or endurance'))
    report.update(report_mode)
    if args.shared_host_bridge_approved:report['candidateHostFirewallRequested']=True
    if args.reference_host_bridge_approved:
        report.update(referenceHostFirewallRequested=True,
            referenceWholeDeadlineMonotonic=args.reference_whole_deadline_monotonic,
            referenceHostFirewallScope='four reference bridges; fresh full1000 preparation each boot; exact normal undo before topology switch',
            referenceHostFirewallBounds=dict(windowSeconds=2365,prepareSeconds=180,hostSeconds=180,
                oracleSeconds=1800,inverseSeconds=185,closingSeconds=20))
    if args.diagnostic_passes or args.setup_pass_diagnostic or args.daemon_pass_attribution:
        report['qualification']='diagnostic pass/CPU polling overhead included; no performance acceptance, network restart or endurance claim'
    if managed_peer is not None:
        report.update(peerProfile=managed_peer['pin'],peerProfileChecks=[],peerProfileErrors=[],
                      managedBootScope='controller-requested observed transitions under one cooperative exclusive rig lease; not sole-cause attribution')
        if mapping_context['mode']=='configured':report['mappingPolicy']=mapping_context
    if original_peer_mode:
        report.update(peerOwnerMode='original-peer',originalPeerChecks=[],originalPeerErrors=[])
    if args.measure_samples:
        report['measurementBudgetPlan']=dict(
            beforeSeconds=180,collectorSeconds=args.measure_samples*(args.interval_seconds+3)+60,
            afterSeconds=180,failureEvidenceSeconds=120,
            maximumMeasurementPolicySeconds=180+args.measure_samples*(args.interval_seconds+3)+60+180+120,
            setupAndUndo=dict(candidatePPPWaitSeconds=480,originalPPPWaitSeconds=480,
                candidateDHCPChildSeconds=[lan['dhcpClients']*3+120 for lan in plan['lans'] if lan['dhcpClients']],
                publicationPreparationSeconds=180,restoredStateRetrySeconds=180,
                referenceForwardingEachSeconds=1800,clientRemovalEachSeconds=10,
                watchdogArmSeconds=10,watchdogDisarmSeconds=10),
            outerSupervisorMaximumSeconds=None,outerContainmentProved=False,
            outerHold='Measurement scopes do not bound original qualification, topology setup, traffic or normal undo. A separate reviewed outer supervisor/normal-undo containment is required; no aggregate wall limit is invented.',
            policy='180-second bookends are bounded refusal, not a sum of every permitted command maximum')
    if lifecycle is not None:
        report['lifecycleBudget']=lifecycle;report['lifecyclePhases']=[]
        report['measurementBudgetPlan']['outerSupervisorMaximumSeconds']=lifecycle['wholeWindowSeconds']
    if args.plan:
        report.update(planReady=True,ownedBootContinuationProved=False)
        save_json(out/'result.json',report);print(json.dumps(dict(planReady=True,applied=False)));return 0
    vm=LabSession(profile,out,report)
    if lifecycle is not None:
        vm.result_byte_limit=lifecycle['toolEvidenceBytes']
        vm.compact_tool_report=report.get('compactToolReport',False)
    vm.save()
    reference=ReferenceState(vm,500,1000,**(dict(mapping_policy='configured',mapping_policy_context=mapping_context)
        if mapping_context['mode']=='configured' else {}));baseline=None;host=None;clients=None;watchdog=None;guard_dir=None
    prepare_scope=post_scope=restore_scope=None
    def begin_phase(name,key):
        scope=Phase(name,lifecycle['phaseSeconds'][key]);scope.__enter__()
        # Local resource bookkeeping cannot block entry to mandatory RESTORE.
        # Original operation journals retain their own publication predicates.
        report['lifecyclePhases'].append(scope.row);return scope
    captured=None;kit=None;switch=None;attempted=False;candidate_firewall=None
    peer_guard=None;owned_boot=None;recovery_pins={};reader=None
    setup_observer=None;setup_attempted=False;setup_ready=False
    sticky_required=bool(args.measure_samples) and plan['variant'] in ('multi','mixed')

    def inputs_unchanged():
        return (report['toolHashes']==source_hashes() and report['preparedSha256']==fingerprint(source/'result.json')
                and report['profileSha256']==fingerprint(args.profile) and report['wireSha256']==fingerprint(wire)
                and report['topologySha256']==fingerprint(source/'topology.json')
                and all(fingerprint(source/'config'/name)==config['candidateHashes'][name] for name in PACKAGES)
                and config['modules']==MODULES()[1]
                and (not report.get('setupDiagnosticReference') or fingerprint(report['setupDiagnosticReference']['path'])==report['setupDiagnosticReference']['sha256'])
                and all(fingerprint(path)==value for path,value in recovery_pins.items()))

    def peer_check(label, *, qualified=False):
        if managed_peer is None and not original_peer_mode:return
        checks = 'originalPeerChecks' if original_peer_mode else 'peerProfileChecks'
        errors = 'originalPeerErrors' if original_peer_mode else 'peerProfileErrors'
        try:
            if peer_guard is None:raise ValueError('current peer identity guard not established')
            proof=(owned_boot.verify(label,require_qualified=qualified) if owned_boot is not None else peer_guard.verify(label))
            report[checks].append(proof)
        except (Exception,KeyboardInterrupt) as error:
            report[errors].append(dict(label=label,error=type(error).__name__+': '+str(error)))
            raise

    def sticky_guard(label):
        verify_target_lock(profile,lock)
        peer_check(label)
        if not inputs_unchanged():raise ValueError('topology sticky source or window inputs changed')

    def dhcp_boot(phase,input_file,label,lock):
        destination=out/(label+'.json')
        argv=['--profile',args.profile,'--phase',phase,'--input',str(input_file),'--output',str(destination),
              '--clients','1000','--maintenance']
        if phase=='renew':argv+=['--input-sha256',fingerprint(input_file)]
        with (out/(label+'.log')).open('x') as stream,contextlib.redirect_stdout(stream):
            code=DHCP_BOOT(argv,lock_descriptor=lock)
        value=json.loads(destination.read_text());vm.check(label+' complete',code==0 and value.get('complete') is True)
        return destination

    def wait_ppp(label,count,old_boot):
        nonlocal setup_observer,setup_attempted,setup_ready
        until=time.monotonic()+480;attempt=0;observations=[]
        while time.monotonic()<until:
            try:
                raw=vm.run(label+'-'+str(attempt),'cat /proc/sys/kernel/random/boot_id; ubus -t 10 call bm.pppoe sessions '+
                           shlex.quote(json.dumps(dict(offset=0,limit=1))),expected=None,timeout=20)
                boot,body=raw.stdout.decode().split('\n',1);value=json.loads(body)
                if (args.setup_pass_diagnostic and label=='candidate-boot' and not setup_attempted
                        and raw.returncode==0 and not raw.stderr and boot!=old_boot
                        and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',boot)):
                    # This read validates roles/PIDs/start times without requiring
                    # ready PPP, DHCP or forwarding. The owner's original
                    # console/serial/config/host checks still run in observe().
                    processes=reference.processes('setup-three-daemons-'+str(attempt),False)
                    setup_attempted=True
                    ids=setup_observed_owner(owned_boot,boot,processes)
                    directory=out/'setup-pass-diagnostic';directory.mkdir(mode=0o700)
                    setup_observer=PassCapture(vm,directory,setup=True,boot=boot,identities=ids,
                        guard=lambda current:peer_check(current,qualified=False))
                    setup_observer.start()
                    setup_ready=True
                good=(raw.returncode==0 and not raw.stderr and boot!=old_boot and value.get('read') is True
                      and value.get('complete') is True and value.get('total')==count)
                observations.append(dict(attempt=attempt,boot=boot,total=value.get('total'),read=value.get('read'),complete=value.get('complete')))
                if good:
                    # Total includes down sessions; every page must show up.
                    reader=TopologyState(vm,plan,{},**(dict(original=baseline) if staged else {}))
                    rows=reader.page(label+'-all-'+str(attempt),'bm.pppoe','sessions','sessions',count)
                    if all(r.get('status')=='up' for r in rows):
                        report[label+'Peer']=read_peer_state([r['ip'] for r in rows],vm.root/'work')
                        save_json(out/(label+'-observations.json'),observations);return boot
            except (ValueError,RuntimeError,subprocess.TimeoutExpired) as error:
                if label=='candidate-boot' and setup_attempted and not setup_ready:raise
                observations.append(dict(attempt=attempt,error=f'{type(error).__name__}: {error}'))
            save_json(out/(label+'-observations.json'),observations);attempt+=1;time.sleep(5)
        if args.setup_pass_diagnostic and label=='candidate-boot' and not setup_ready:
            raise SetupDiagnosticRefused('setup diagnostic refused: no new boot with three validated daemon identities')
        raise RuntimeError('all PPP sessions not ready after bounded reboot wait: '+label)

    def forward_reference(label,proof):
        if args.reference_host_bridge_approved:
            if active_phase() is not None:active_phase().admit(sum(lifecycle['reference'].values()) if lifecycle else 2365)
            return reference_host_oracle(profile,proof,out/label,lock,vm,sticky_guard,
                args.reference_whole_deadline_monotonic,report,lifecycle_budget=lifecycle)
        directory=out/label;directory.mkdir()
        spec=reference_forwarding_plan(profile,proof,directory)
        code=execute(spec['argv'],directory/'stdout.log',directory/'stderr.log',spec['timeoutSeconds'],'maintenance','scale')
        value=json.loads((directory/'raw.json').read_text())
        vm.check(label+' 2000 TCP/UDP flows',code==0 and value.get('complete') is True)
        return value

    with target_lock(profile) as lock:
        try:
            if lifecycle is not None:prepare_scope=begin_phase('prepare','prepare')
            vm.ownership();board=vm.call('board','system','board')
            if managed_peer is not None:
                from peer_profile import PeerProfileGuard
                peer_guard=PeerProfileGuard(vm,managed_peer,lock);peer_check('initial')
            elif original_peer_mode:
                peer_guard=OriginalPeerIdentityGuard(vm,lock);peer_check('initial')
            vm.check('pinned scale firmware',board.get('hostname')=='bm-scale-s500' and board.get('release',{}).get('version')=='25.12.5'
                     and board.get('release',{}).get('revision')=='r33051-f5dae5ece4')
            vm.run('unchanged-uci','test -z "$(uci changes)" && test "$(uci get bm_agent.main.native)" = 0')
            baseline=reference.read('before')
            if mapping_context['mode']=='configured':
                state_context(baseline,mapping_context)
                report['mappingPolicyWitness']=baseline['mappingPolicyWitness']
            for name in PACKAGES:
                vm.check('prepared baseline '+name,digest(vm.read('config-'+name,'cat /etc/config/'+name))==config['inputHashes'][name])
            for name in ['wanbind-rig_multi1.json','wanbind-rig_multi2.json']:
                vm.run('absent-'+name,'test ! -e /etc/bm/state/'+name+' && test ! -L /etc/bm/state/'+name)
            until=time.monotonic()+120
            while True:
                saved=json.loads(vm.read('sticky','cat /etc/bm/state/wanbind-rig_clients.json'))
                try:report['stickyBefore']=sticky_proof(saved,baseline['inventory']);break
                except ValueError:
                    if time.monotonic()>=until:raise
                    time.sleep(5)
            captured=dhcp_boot('capture',wire,'dhcp-original-capture',lock)
            forward_reference('forwarding-original-before',wire)
            peer_check('original-workload-before')
            # Persistent kit deliberately lives outside /tmp so both console
            # restoration and the host watchdog survive the candidate reboot.
            vm.remote='/root/bm-rig-topology-'+vm.stamp
            private=vm.root/'recovery'/('topology-'+vm.stamp);private.mkdir(mode=0o700,parents=True)
            report['privateRecovery']=str(private)
            vm.run('stage','umask 077; mkdir '+vm.remote+' && mkdir '+vm.remote+'/original '+vm.remote+'/candidate && tar -C /etc -cf '+vm.remote+'/backup.tar config bm')
            backup=vm.read('backup','cat '+vm.remote+'/backup.tar');backup_file=private/'backup.tar'
            with backup_file.open('xb') as stream:os.fchmod(stream.fileno(),0o600);stream.write(backup)
            for name in PACKAGES:
                vm.upload('candidate-'+name,(source/'config'/name).read_bytes())
                vm.run('stage-'+name,'cp -p /etc/config/'+name+' '+vm.remote+'/original/'+name+' && mv '+vm.remote+'/candidate-'+name+' '+vm.remote+'/candidate/'+name)
            switch=switch_script(vm.remote,digest(backup),config['inputHashes'],config['candidateHashes'])
            vm.upload('switch.sh',switch.encode());vm.console('sh -n '+vm.remote+'/switch.sh && sh '+vm.remote+'/switch.sh verify','verify-kit')
            kit=dict(schema=1,target='bm-scale-s500',ssh='127.0.0.1:2222',remote=vm.remote,backupSha256=digest(backup),
                     originalHashes=config['inputHashes'],candidateHashes=config['candidateHashes'],switchSha256=digest(switch.encode()))
            generation=recovery_identity(profile)
            if managed_peer is not None:
                if (generation['hostIdentity']!=managed_peer['descriptor']['hostIdentity']
                        or generation['vmIdentity']!=managed_peer['descriptor']['vmIdentity']):
                    raise ValueError('topology recovery generation differs from immutable managed activation')
            kit['recoveryIdentity']=generation
            kit_file=private/'kit.json';save_json(kit_file,kit);report['kit']=kit
            recovery_pins.update({backup_file:fingerprint(backup_file),kit_file:fingerprint(kit_file)})
            guard_dir=private/'guard';guard_dir.mkdir(mode=0o700)
            start=process_identity(dict(path=str(os.getpid()),stat=pathlib.Path('/proc/self/stat').read_text()))[1]
            with (guard_dir/'process.log').open('xb') as stream:
                watchdog=subprocess.Popen([sys.executable,str(RIG/'topology-watchdog.py'),'--profile',args.profile,'--kit',str(kit_file),
                    '--kit-sha256',fingerprint(kit_file),'--directory',str(guard_dir),'--controller-pid',str(os.getpid()),'--controller-start',str(start)],
                    stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
            deadline=time.monotonic()+10
            while not (guard_dir/'watchdog.json').exists() and watchdog.poll() is None and time.monotonic()<deadline:time.sleep(.2)
            watch=json.loads((guard_dir/'watchdog.json').read_text()) if (guard_dir/'watchdog.json').is_file() else {}
            vm.check('host recovery watchdog armed',watchdog.poll() is None and watch.get('armed') is True
                     and watch.get('recoveryIdentity')==generation and watch.get('fired') is False)
            verify_recovery_generation(profile,generation)
            if managed_peer is not None:
                owned_boot=TopologyOwnedBoot(vm,managed_peer,lock,kit,plan,watchdog,guard_dir,inputs_unchanged)
            elif original_peer_mode:
                owned_boot=OriginalPeerMeasurementOwner(vm,peer_guard,lock,kit,plan,watchdog,guard_dir,inputs_unchanged,
                    reference=reference,baseline=baseline,sticky=saved,wire_path=wire,capture_path=captured,
                    forward_path=out/'forwarding-original-before/raw.json')
            host=HostTopology(plan,private/'host');report['host']=host.prepare();vm.save()
            peer_check('candidate-before-switch')
            attempted=True;report['applied']=True;vm.save()
            if owned_boot is None:vm.console('sh '+vm.remote+'/switch.sh candidate','apply-candidate',
                before_send=lambda:verify_recovery_generation(profile,kit['recoveryIdentity']))
            else:owned_boot.trigger('candidate')
            candidate_boot=wait_ppp('candidate-boot',plan['expected']['pppoe'],baseline['snapshot']['boot'].strip())
            if owned_boot is not None and owned_boot.current_boot!=candidate_boot:owned_boot.observe(candidate_boot)
            if args.setup_pass_diagnostic and setup_observer is None:
                raise SetupDiagnosticRefused('setup diagnostic refused: no new boot with three validated daemon identities')
            proofs={};proof_paths={}
            for lan in plan['lans']:
                if not lan['dhcpClients']:continue
                peer_check(lan['name']+'-before-dhcp')
                destination=out/(lan['name']+'-dhcp.json')
                proof_paths[lan['name']]=destination
                cmd=[sys.executable,str(RIG/'dhcp-wire-vm.py'),'--identity',profile['identity'],'--known-hosts',profile['knownHosts'],
                    '--output',str(destination),'--clients',str(lan['dhcpClients']),'--topology',str(source/'topology.json'),'--lan-name',lan['name'],
                    '--window','1']  # paced acquisition, not a simultaneous DHCP storm
                code=execute(cmd,out/(lan['name']+'-dhcp.log'),out/(lan['name']+'-dhcp.stderr'),lan['dhcpClients']*3+120,'maintenance','scale')
                proofs[lan['name']]=json.loads(destination.read_text());vm.check(lan['name']+' real DHCP complete',code==0 and proofs[lan['name']].get('complete') is True)
                peer_check(lan['name']+'-after-dhcp')
            reader=TopologyState(vm,plan,proofs,**(dict(original=baseline) if staged else {}));deadline=time.monotonic()+180;attempt=0
            while True:
                try:before=reader.read('topology-before-'+str(attempt));break
                except (ValueError,RuntimeError) as error:
                    report.setdefault('pending',[]).append(str(error));vm.save()
                    if time.monotonic()>=deadline:raise
                    attempt+=1;time.sleep(5)
            if sticky_required:
                # Preparation may wait only for exact matching subset publication.
                # The mandatory sticky bracket remains terminal and separate.
                from topology_sticky import await_publication
                remaining=deadline-time.monotonic()
                if not math.isfinite(remaining) or not 0 < remaining <= 180:
                    raise TimeoutError('topology preparation deadline before publication readiness')
                with PREPARATION_SCOPE(remaining,'scale'):
                    sticky_guard('publication-setup-before')
                    before=await_publication(reader,before,deadline,sticky_guard)
                    sticky_guard('publication-setup-after')
                    if time.monotonic()>=deadline:
                        raise TimeoutError('topology preparation deadline after publication readiness')
                # The exact reader is retained by owned qualify_current.
                reader.enable_sticky(sticky_guard)
                before=reader.read('topology-sticky-before')
            clients=TopologyClients(plan,private/'clients');clients.prepare(before['clients']);report['clientOwnership']=clients.report
            if args.shared_host_bridge_approved:
                candidate_firewall=CANDIDATE_FIREWALL['CandidateBridgeWindow'](profile,plan,host,clients,before,lock,vm,
                    private/'candidate-host-firewall',sticky_guard,reader,proof_paths,
                    **(dict(lifecycle_budget=lifecycle, whole_deadline=args.reference_whole_deadline_monotonic) if lifecycle is not None else {}))
                report['candidateHostFirewall']=candidate_firewall.report;vm.save()
                if active_phase() is not None:active_phase().admit(lifecycle['prepare']['candidateHOSTOpening'])
                candidate_firewall.enable();vm.save()
            peer_check('candidate-before-forwarding')
            def candidate_forward(current):
                vm.check('current topology agrees with prepared clients',all(before[k]==current[k] for k in ('clients','kernel','boot')))
                flow={};report['forwarding']=flow;run_batch(current['clients'],flow,vm.save)
                vm.check('every topology client TCP/UDP flow',flow.get('complete') is True)
                return flow
            if owned_boot is None:
                candidate_forward(before);after=reader.read('topology-after')
            else:
                current=owned_boot.qualify_current(reader,candidate_forward,proof_paths);after=current['state']
            vm.check('topology stable through traffic',before['clients']==after['clients'] and before['kernel']==after['kernel'] and before['boot']==after['boot'])
            if sticky_required:
                from topology_sticky import same_phase
                report['topologyStickyForwardingProof']=same_phase(plan,before,after)
            if owned_boot is not None:
                peer_check('candidate-qualified',qualified=True)
            if args.measure_samples:
                if prepare_scope is not None:
                    prepare_scope.close(success=True);prepare_scope=None;vm.save()
                if setup_observer is not None:
                    report['setupPassDiagnostic']=setup_observer.finish();vm.save()
                    vm.check('setup diagnostic collection complete',report['setupPassDiagnostic']['complete'])
                    report['setupDiagnosticReference']=setup_observer.setup_reference()
                if args.daemon_pass_attribution:
                    report['daemonPassAttribution']=daemon_attribution(args,vm,reader,clients,owned_boot,lock,sticky_guard,source,out)
                argv=['--profile',args.profile,'--topology',str(source/'topology.json'),'--wire-directory',str(out),'--out',str(out/'measurement'),
                      '--samples',str(args.measure_samples),'--interval-seconds',str(args.interval_seconds),'--minimum-passes',str(args.minimum_passes)]
                if args.diagnostic_passes or args.setup_pass_diagnostic or args.daemon_pass_attribution: argv.append('--diagnostic-observer')
                if setup_observer is not None:
                    argv+=['--setup-diagnostic',report['setupDiagnosticReference']['path'],
                           '--setup-diagnostic-sha256',report['setupDiagnosticReference']['sha256']]
                if sticky_required:argv.append('--verify-topology-sticky')
                if managed_peer is not None:argv+=['--peer-profile',args.peer_profile,'--peer-profile-sha256',args.peer_profile_sha256]
                observer=None
                try:
                    if args.diagnostic_passes:
                        directory=out/'pass-diagnostic';directory.mkdir(mode=0o700)
                        observer=PassCapture(vm,directory);observer.start()
                    with (out/'measurement.log').open('x') as stream,contextlib.redirect_stdout(stream):
                        if owned_boot is None:code=MEASURE(argv,lock_descriptor=lock)
                        else:
                            code=owned_measurement(argv,args.measure_samples,args.interval_seconds,lock,owned_boot,peer_check,
                                original_peer=original_peer_mode,original_reference=baseline if staged else None)
                finally:
                    if observer is not None:
                        report['passDiagnostic']=observer.finish();vm.save()
                report['measurement']=json.loads((out/'measurement'/'summary.json').read_text())
                if args.diagnostic_passes:
                    report['measurement']['diagnosticOnly']=True
                    vm.check('pass diagnostic collection complete',report['passDiagnostic']['complete'])
                vm.check('topology performance/resource gates',code==0 and report['measurement'].get('passed') is True)
                if lifecycle is not None:post_scope=begin_phase('post-measurement','postMeasurement')
                peer_check('measurement-before-forwarding',qualified=True)
                flow={};report['forwardingAfterMeasurement']=flow;run_batch(before['clients'],flow,vm.save)
                vm.check('every client TCP/UDP after measurement',flow.get('complete') is True)
                peer_check('measurement-after-forwarding',qualified=True)
                final=reader.read('topology-after-measurement')
                vm.check('topology remains stable',before['clients']==final['clients'] and before['kernel']==final['kernel'] and before['boot']==final['boot'])
                if sticky_required:
                    from topology_sticky import same_phase
                    report['topologyStickyPhaseProof']=same_phase(plan,before,final)
                    reader.check_sticky()
            peer_check('functional-complete',qualified=True)
            if sticky_required:
                closing=reader.read('topology-pre-restore')
                report['topologyStickyClosingProof']=same_phase(plan,before,closing)
                reader.check_sticky()
            if prepare_scope is not None:prepare_scope.close(success=True);prepare_scope=None
            if post_scope is not None:post_scope.close(success=True);post_scope=None
            report['functionalComplete']=True
        except (Exception,KeyboardInterrupt) as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            # An expired preparation deadline never propagates into mandatory undo.
            reset_phase();prepare_scope=post_scope=None
            if lifecycle is not None:restore_scope=begin_phase('restore','restore')
            # Close the setup observer before host or guest normal restoration,
            # including every parent failure after a partially started capture.
            if setup_observer is not None:
                try:report['setupPassDiagnostic']=setup_observer.finish();vm.save()
                except (Exception,KeyboardInterrupt) as error:report['setupDiagnosticCleanupError']=str(error)
            # Guest restoration is attempted even when host cleanup fails.
            try:peer_check('cleanup-before',qualified=report['functionalComplete'])
            except (Exception,KeyboardInterrupt) as error:
                report['peerProfileCleanupError']=f'{type(error).__name__}: {error}'
            candidate_links_safe=True
            try:
                CANDIDATE_FIREWALL['candidate_before_link_cleanup'](candidate_firewall)
                if candidate_firewall is not None:report['candidateHostFirewall']=candidate_firewall.report;vm.save()
            except (Exception,KeyboardInterrupt) as error:
                candidate_links_safe=False
                report['candidateHostFirewallCleanupError']=f'{type(error).__name__}: {error}'
                report['hostRecoveryError']=report['candidateHostFirewallCleanupError']
            try:
                if candidate_links_safe and clients is not None:clients.restore();report['clientOwnership']=clients.report
            except (Exception,KeyboardInterrupt) as error:report['hostRecoveryError']=f'{type(error).__name__}: {error}'
            try:
                if candidate_links_safe and host is not None:report['host']=host.restore()
            except (Exception,KeyboardInterrupt) as error:
                report.setdefault('hostRecoveryError',f'{type(error).__name__}: {error}')
                report['hostTopologyRecoveryError']=f'{type(error).__name__}: {error}'
            try:
                if attempted:
                    # Restoration must not depend on SSH still working.
                    if owned_boot is None:
                        vm.console("printf 'BM_TOPOLOGY_BOOT:%s\\n' \"$(cat /proc/sys/kernel/random/boot_id)\"; echo '"+
                            kit['switchSha256']+'  '+vm.remote+"/switch.sh' | sha256sum -c - && sh "+vm.remote+'/switch.sh original','restore-original',
                            before_send=lambda:verify_recovery_generation(profile,kit['recoveryIdentity']))
                        hits=re.findall(r'(?:^|\n)BM_TOPOLOGY_BOOT:([0-9a-f-]{36})\r?\n',(out/'restore-original.console').read_text())
                        if len(hits)!=1:raise ValueError('console did not identify the pre-restore boot')
                        old_boot=hits[0]
                    else:
                        peer_check('original-before-switch');old_boot=owned_boot.current_boot;owned_boot.trigger('original')
                    original_boot=wait_ppp('original-boot',500,old_boot)
                    if owned_boot is not None:owned_boot.observe(original_boot)
                    peer_check('original-before-dhcp')
                    renewed=normal_restore_dhcp(args.original_restore_dhcp,profile,captured,out,lock,dhcp_boot,vm)
                    peer_check('original-after-dhcp')
                    deadline=time.monotonic()+180;attempt=0
                    while True:
                        try:after=reference.read('restored-'+str(attempt));break
                        except (ValueError,RuntimeError):
                            if time.monotonic()>=deadline:raise
                            attempt+=1;time.sleep(5)
                    if owned_boot is None:
                        report['recoveryProof']=restored_proof(baseline,after)
                        forward_reference('forwarding-original-after',renewed)
                    else:
                        current=owned_boot.qualify_current(reference,
                            lambda _:forward_reference('forwarding-original-after',renewed),{'original':renewed},baseline=baseline)
                        report['recoveryProof']=current['recoveryProof']
                        peer_check('restored-final',qualified=True)
                    report['restored']=True
                else:
                    if peer_guard is not None:peer_check('unchanged-cleanup')
                    report['restored']=True
            except (Exception,KeyboardInterrupt) as error:
                report['recoveryError']=f'{type(error).__name__}: {error}'
                if managed_peer is not None and attempted and kit is not None:
                    # Independent recovery is deliberately boot-independent.
                    # It requests the pinned original restore without granting
                    # a continuation or changing either failed verdict.
                    report['emergencyUsed']=True
                    try:
                        vm.console("echo '"+kit['switchSha256']+'  '+vm.remote+"/switch.sh' | sha256sum -c - && sh "+vm.remote+'/switch.sh original','emergency-original',
                            before_send=lambda:verify_recovery_generation(profile,kit['recoveryIdentity']))
                        report['emergencyRestoreRequested']=True
                    except (Exception,KeyboardInterrupt) as rescue:
                        report['emergencyConsoleError']=f'{type(rescue).__name__}: {rescue}'
            if managed_peer is not None and owned_boot is not None and report['restored'] and owned_boot.state=='original-qualified':
                report['peerRollbackAttempted']=True;vm.save()
                try:
                    inputs=owned_boot.rollback_inputs(profile,managed_peer,lock)
                    peer_out=out/'peer-rollback'
                    argv=['--phase','rollback','--profile',args.profile,'--out',str(peer_out),
                        '--unit-cache-500','--verify-workload','--peer-profile',args.peer_profile,'--peer-profile-sha256',args.peer_profile_sha256,
                        '--before',inputs['state']['path'],'--before-sha256',inputs['state']['sha256'],
                        '--wire-clients',inputs['wire']['path'],'--wire-sha256',inputs['wire']['sha256']]
                    if mapping_context['mode']=='configured':argv+=['--mapping-policy','configured']
                    with (out/'peer-rollback.log').open('x') as stream,contextlib.redirect_stdout(stream):
                        with MEASUREMENT_SCOPE(1020,'scale',cleanup_seconds=60):
                            code=PEER_ROLLBACK(argv,lock_descriptor=lock,owned_topology=owned_boot)
                    report['peerRollback']=json.loads((peer_out/'result.json').read_text())
                    if code!=0 or report['peerRollback'].get('complete') is not True:
                        raise ValueError('owned topology peer rollback did not close; retain both recovery journals')
                    from peer_profile import restored_rollback_witness
                    witness=restored_rollback_witness(peer_out/'result.json',fingerprint(peer_out/'result.json'),profile)
                    report['peerRollbackClosed']=True;report['currentOwnedRollback']=witness['rollback']
                    owned_boot.state='handoff-closed'
                except (Exception,KeyboardInterrupt) as error:
                    report['peerRollbackError']=f'{type(error).__name__}: {error}'
                    if (out/'peer-rollback/result.json').exists():
                        report['peerRollback']=json.loads((out/'peer-rollback/result.json').read_text())
                    report['peerRecoveryPending']=True
            if watchdog is not None and report['restored'] and not report.get('peerRollbackAttempted'):
                try:
                    (guard_dir/'disarm').touch(exist_ok=False);code=watchdog.wait(timeout=10)
                    report['watchdog']=json.loads((guard_dir/'watchdog.json').read_text())
                    vm.check('watchdog exited without intervention',code==0 and report['watchdog'].get('complete') is True and report['watchdog'].get('fired') is False)
                except (Exception,KeyboardInterrupt) as error:report['watchdogError']=str(error)
            if watchdog is not None and (not report['restored'] or (report.get('peerRollbackAttempted') and not report.get('topologyHandoff'))):
                report['watchdogRecoveryPending']=True
            try:report['inputsUnchanged']=inputs_unchanged()
            except (Exception,KeyboardInterrupt) as error:
                report['inputsUnchanged']=False;report['provenanceError']=f'{type(error).__name__}: {error}'
            if sticky_required:
                report['topologyStickyWitnesses']=reader.sticky_witnesses if reader is not None else []
                try:
                    if reader is None:raise ValueError('topology sticky reader missing')
                    labels=sticky_boundary_labels(owned=owned_boot is not None,
                        daemon=args.daemon_pass_attribution,rounds=args.daemon_profile_rounds)
                    reader.check_sticky(labels)
                    report['topologyStickyComplete']=True
                except (Exception,KeyboardInterrupt) as error:
                    report['topologyStickyComplete']=False
                    report['topologyStickyCleanupError']=f'{type(error).__name__}: {error}'
            if args.reference_host_bridge_approved:
                reference_phases=report.get('referenceHostFirewall',{})
                report['referenceHostFirewallComplete']=(set(reference_phases)=={'forwarding-original-before','forwarding-original-after'}
                    and all(value.get('complete') is True and value.get('restored') is True for value in reference_phases.values()))
                if any(value.get('restored') is not True for value in reference_phases.values()):report['restored']=False
            if restore_scope is not None:
                try:restore_scope.close(success=True)
                except Exception as error:report['lifecycleClosingError']=type(error).__name__+': '+str(error)
                restore_scope=None
            report['complete']=(not report.get('lifecycleClosingError') and report['functionalComplete'] and report['restored'] and report['inputsUnchanged']
                and (not args.reference_host_bridge_approved or report.get('referenceHostFirewallComplete') is True)
                and (not args.shared_host_bridge_approved or report.get('candidateHostFirewall',{}).get('restored') is True)
                and (not args.setup_pass_diagnostic or (report.get('setupPassDiagnostic',{}).get('complete') is True and not report.get('setupDiagnosticCleanupError')))
                and report.get('host',{}).get('restored') is True and report.get('clientOwnership',{}).get('restored') is True
                and report.get('watchdog',{}).get('exitReason')=='disarmed'
                and (managed_peer is None or report.get('peerRollbackClosed') is True)
                and (not sticky_required or report.get('topologyStickyComplete') is True)
                and not any(report.get(k) for k in ['error','recoveryError','hostRecoveryError','watchdogError','provenanceError','peerProfileErrors','emergencyUsed','peerProfileCleanupError','peerRollbackError','peerRecoveryPending','topologyStickyCleanupError','originalPeerErrors']))
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
            if owned_boot is not None:owned_boot.close()
    print(json.dumps({k:report.get(k) for k in ['complete','functionalComplete','restored','error','recoveryError','hostRecoveryError']}))
    return 0 if report['complete'] else 1


def main(argv=None):
    if active_phase() is not None:raise ValueError('topology parent cannot inherit an active phase')
    try:return _main(argv)
    finally:reset_phase()


if __name__=='__main__':raise SystemExit(main())
