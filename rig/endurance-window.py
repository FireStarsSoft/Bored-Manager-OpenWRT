#!/usr/bin/env python3
"""Continuous ucode endurance on bm-scale-s500 :2222, using bounded windows.

No backend switch, service restart, network restart, image change or C build.
Renewals and one-WAN reconnects use the same tested standalone tools. Raw
windows stay on the host; the 2 GiB guest retains at most 20 observations.
"""
import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import pathlib
import runpy
import shutil
import subprocess
import time

from daemon_recovery import identities as daemon_identities
from activity_metrics import PassCheckpoints
from elapsed_clock import clock_name, now
from endurance import (Series, verdict, capture_sticky, OPERATION_MODES, operation_scope,
    duration_observation, observation_metrics_problems, observation_activity_problems)
from lab_session import LabSession, _spool_pin, _spool_identity, SPOOL_STDOUT_CAP, SPOOL_STDERR_CAP
from network_recovery import kernel_proof, platform_identities
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute, fingerprint, run_case, save_json, source_hashes, target_lock
from scale_state import ReferenceState
from resource_review import load_policy, capture_identity, check_window, assess_resources, policy_unchanged

RECONNECT = runpy.run_path(str(RIG/'reconnect-window.py'))['main']


def browser_argv(args, profile, output, script='luci-browser.mjs'):
    windows = args.node.lower().endswith('.exe')
    def native_path(path):
        return subprocess.check_output(['wslpath','-w',str(path)],text=True).strip() if windows else str(path)
    command = [args.node, native_path(RIG/script), '--profile', native_path(profile['profilePath']),
        '--out', native_path(output), '--lan', str(args.lan), '--source','rig_clients',
        '--password-file', str(pathlib.Path(profile['rigRoot'])/'.secrets/root-password'), '--browser', args.browser,
        '--contract-rev',str(args.contract_rev), '--navigation-mode','rapid']
    if windows: command += ['--wsl-distro',args.wsl_distro]
    return command


class BrowserCommandError(RuntimeError):
    """A browser command or its required report failed; raw logs remain evidence."""


BROWSER_REPORT_CAP=4*1024**2
BROWSER_DIAGNOSTIC_SECONDS=5


def browser_command(argv, target, stdout, stderr, timeout, record, save, after=None):
    """Retain first command failure; bound diagnostics before existing peer checks."""
    result_path=target/'result.json'
    record.update(command=list(argv),exitCode=None,complete=False,resultPath=str(result_path),resultAvailable=False)
    save()
    primary=None; returned=False; result=None

    def note(error):
        nonlocal primary
        if primary is None:primary=error
        else:record.setdefault('secondaryErrors',[]).append(type(error).__name__+': '+str(error))
        record['error']=type(primary).__name__+': '+str(primary)
        record['complete']=False

    def persist():
        try:save()
        except (Exception,KeyboardInterrupt) as error:note(error)

    try:
        record['exitCode']=execute(argv,stdout,stderr,timeout,'observe','scale')
        returned=True
        if record['exitCode'] != 0:
            note(BrowserCommandError(f"browser command exit {record['exitCode']}; stderr: {stderr}"))
    except (Exception,KeyboardInterrupt) as error:
        note(error)
        record['commandError']=type(error).__name__+': '+str(error)
    persist()
    deadline=time.monotonic()+BROWSER_DIAGNOSTIC_SECONDS
    record['diagnosticSeconds']=BROWSER_DIAGNOSTIC_SECONDS

    def evidence(path, cap, pin):
        pin.update(path=str(path),available=False,complete=False,capped=False,truncated=False,capBytes=cap)
        try:
            row=path.lstat();pin.update(available=True,observedBytes=row.st_size)
            if row.st_size>cap:pin.update(capped=True,truncated=True)
            found=_spool_pin(path,cap,deadline)
            pin.update(found,complete=True)
            return found
        except (Exception,KeyboardInterrupt) as error:
            pin['readError']=type(error).__name__+': '+str(error)
            pin['truncated']=pin['capped'] or isinstance(error,TimeoutError) or 'changed' in str(error) or 'exceeds byte bound' in str(error)
            if 'exceeds byte bound' in str(error):pin['capped']=True
            raise

    try:
        for name,path,cap in [('stdout',stdout,SPOOL_STDOUT_CAP),('stderr',stderr,SPOOL_STDERR_CAP)]:
            pin={};record[name]=pin
            try:evidence(path,cap,pin)
            except (Exception,KeyboardInterrupt) as error:note(error)
        persist()
        try:
            record['resultAvailable']=result_path.is_file()
            pin={};record['resultEvidence']=pin
            found=evidence(result_path,BROWSER_REPORT_CAP,pin)
            fd=os.open(result_path,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as stream:
                if _spool_identity(os.fstat(stream.fileno()))!=found['identity']:raise ValueError('browser result FD changed')
                if time.monotonic()>=deadline:raise TimeoutError('browser result read deadline')
                body=stream.read(BROWSER_REPORT_CAP+1)
                if len(body)>BROWSER_REPORT_CAP:raise ValueError('browser result exceeds byte bound')
                if _spool_identity(os.fstat(stream.fileno()))!=found['identity']:raise ValueError('browser result FD changed')
            if hashlib.sha256(body).hexdigest()!=found['sha256'] or _spool_pin(result_path,BROWSER_REPORT_CAP,deadline)!=found:
                raise ValueError('browser result bytes changed')
            record['sha256']=found['sha256']
            result=json.loads(body)
            if not isinstance(result,dict):raise ValueError('browser child report must be one JSON object')
            record['childComplete']=result.get('complete') is True
            if time.monotonic()>=deadline:raise TimeoutError('browser result parse deadline')
            if not record['childComplete']:raise BrowserCommandError(f"browser command exit 0 but child report incomplete: {result_path}; stderr: {stderr}")
        except (Exception,KeyboardInterrupt) as error:
            record['resultError']=type(error).__name__+': '+str(error)
            if 'sha256' not in record and 'resultEvidence' in record:
                record['resultEvidence']['complete']=False
                record['resultEvidence'].pop('sha256',None)
            if primary is None:note(BrowserCommandError(f"browser command exit 0 but required report unreadable: {result_path}; {record['resultError']}; stderr: {stderr}"))
            else:note(error)
    finally:
        # Diagnostic/save failure cannot skip the existing returned-command peer check.
        if returned and after is not None:
            try:after()
            except (Exception,KeyboardInterrupt) as error:note(error)
    if primary is None:record['complete']=True
    persist()
    if primary is not None:raise primary
    return result


def activity_case(kind, plan, profile, directory, options, lock_fd, host_forwarding, event, save):
    if host_forwarding is not None and kind in ('forwarding','dhcp-renew'):
        from endurance_host_forwarding import ForwardingContext
        context=ForwardingContext(host_forwarding,profile,lock_fd,directory.with_name(directory.name+'-host-forwarding'))
        event['hostForwarding']=context.row;save()
        return context.run(plan,directory,options)
    return run_case(plan,profile,directory,options,lock_descriptor=lock_fd)


def final_verdict(report):
    """Keep strict acceptance; publish only coverage from a separate evidence view."""
    value=verdict(report)
    if report.get('continueLatencyOnlyFailures') is True:
        observation=verdict({**report,'observeBudgetFailures':True})
        value.update(observationComplete=observation['observationComplete'],
            overBudgetWindowCount=report['overBudgetWindowCount'])
        if not value['complete']:value['performanceAccepted']=False
    return value


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out','wire-clients','node','browser']: parser.add_argument('--'+name,required=True)
    for name in ['wan','lan']: parser.add_argument('--'+name,type=int,required=True)
    parser.add_argument('--operation-mode',choices=OPERATION_MODES,default='recovery')
    parser.add_argument('--observe-budget-failures',action='store_true',
        help='normal-operation diagnostics only: retain failed pass budgets and continue resource observation')
    parser.add_argument('--continue-latency-only-failures',action='store_true',
        help='fresh normal-operation only: continue proved duration failures; strict acceptance still fails')
    parser.add_argument('--hours',type=int,default=24,help='1..24; less than 24 is diagnostic only')
    parser.add_argument('--smoke-minutes',type=int,help='1..60, never qualifies as endurance')
    parser.add_argument('--interval-seconds',type=int,default=32,help='1..60; 32 recommended for independent binding passes')
    parser.add_argument('--contract-rev',type=int,default=16)
    parser.add_argument('--wsl-distro',default='Ubuntu')
    parser.add_argument('--section',default='r5101')
    for name in ['luci-preparation','luci-artifact','usign']: parser.add_argument('--'+name)
    parser.add_argument('--peer-profile')
    parser.add_argument('--peer-profile-sha256')
    parser.add_argument('--host-forwarding-request')
    parser.add_argument('--host-forwarding-request-sha256')
    parser.add_argument('--resource-review-policy')
    parser.add_argument('--resource-review-policy-sha256')
    parser.add_argument('--maintenance',action='store_true')
    parser.add_argument('--plan',action='store_true')
    args=parser.parse_args(argv); profile=load_profile(args.profile)
    if args.observe_budget_failures and args.operation_mode!='normal-operation':
        parser.error('--observe-budget-failures requires --operation-mode normal-operation')
    if args.continue_latency_only_failures and (args.operation_mode!='normal-operation' or args.observe_budget_failures):
        parser.error('--continue-latency-only-failures requires normal-operation and excludes --observe-budget-failures')
    observe_duration=args.observe_budget_failures or args.continue_latency_only_failures
    if bool(args.peer_profile) != bool(args.peer_profile_sha256):
        parser.error('--peer-profile and --peer-profile-sha256 are required together')
    if bool(args.host_forwarding_request) != bool(args.host_forwarding_request_sha256):
        parser.error('--host-forwarding-request and --host-forwarding-request-sha256 are required together')
    if bool(args.resource_review_policy) != bool(args.resource_review_policy_sha256):
        parser.error('--resource-review-policy and --resource-review-policy-sha256 are required together')
    resource_selection=None
    if args.resource_review_policy:
        resource_selection=load_policy(args.resource_review_policy,args.resource_review_policy_sha256,args.operation_mode)
    host_forwarding=None
    if args.host_forwarding_request:
        from endurance_host_forwarding import load_request, ForwardingContext
        host_forwarding=load_request(args.host_forwarding_request,args.host_forwarding_request_sha256,profile,args.operation_mode)
    if any([args.luci_preparation,args.luci_artifact,args.usign]) and not all([args.luci_preparation,args.luci_artifact,args.usign]):
        parser.error('temporary LuCI window requires --luci-preparation, --luci-artifact and --usign together')
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if not args.maintenance or (not args.plan and (os.geteuid()!=0 or not hasattr(os,'setns'))):
        parser.error('root Linux/WSL and --maintenance required; --plan needs no root or network')
    if (not 1<=args.wan<=500 or not 1<=args.lan<=1000 or not 1<=args.hours<=24
            or not 1<=args.interval_seconds<=60 or args.smoke_minutes is not None and not 1<=args.smoke_minutes<=60):
        parser.error('WAN 1..500, LAN 1..1000, hours 1..24, smoke minutes 1..60 and interval 1..60')
    if args.operation_mode=='recovery':
        from reconnect_proof import recovery_script
        recovery_script('/tmp/bm-rig-transition-1','11111111-2222-3333-4444-555555555555','0'*64,args.section)
    out, original_wire = pathlib.Path(args.out).resolve(),pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not original_wire.is_file(): parser.error('new external evidence path and real DHCP proof required')
    managed_peer=None
    if args.peer_profile:
        from peer_profile import load_managed_profile,PeerProfileGuard
        loader,peer_guard_type=load_managed_profile,PeerProfileGuard
        if args.operation_mode=='normal-operation':
            from peer_profile import load_ordinary_profile,OrdinaryPeerProfileGuard
            loader,peer_guard_type=load_ordinary_profile,OrdinaryPeerProfileGuard
        managed_peer=loader(args.peer_profile,args.peer_profile_sha256,profile)
    requested=(args.smoke_minutes*60 if args.smoke_minutes is not None else args.hours*3600)
    out.mkdir(parents=True,exist_ok=False,mode=0o700)
    report=dict(schema=1,case='continuous-ucode-endurance',complete=False,enduranceAccepted=False,calibrated=False,
        target=profile['name'],ssh='127.0.0.1:2222',requestedLoad=dict(wan=args.wan,lan=args.lan),
        requestedSeconds=requested,elapsedClock=clock_name(),activities=[],windows=[],stateProved=False,continuousIdentities=False,
        toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),wireSha256=fingerprint(original_wire),
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        operationMode=args.operation_mode,afterFaultAcceptance=False,scope=operation_scope(args.operation_mode))
    if args.observe_budget_failures:
        report.update(observeBudgetFailures=True,diagnosticOnly=True,performanceAccepted=False,
            observationComplete=False,budgetObservations=[],overBudgetWindowCount=0)
    if args.continue_latency_only_failures:
        report.update(continueLatencyOnlyFailures=True,latencyContinuationPolicy='proved-duration-only-v1',
            observationComplete=False,budgetObservations=[],overBudgetWindowCount=0)
    if managed_peer is not None:
        report['peerProfile']=dict(pin=managed_peer['pin'],checks=[])
    if host_forwarding is not None:
        report['hostForwarding']=dict(request=host_forwarding['pin'],perActivity=True,maxWindowSeconds=2365)
    if resource_selection is not None:
        report['resourceReview']=resource_selection
    resource_checks=[];resource_history=[]
    vm=LabSession(profile,out,report); series=Series(operation_mode=args.operation_mode); checkpoints=PassCheckpoints(); vm.save()
    reader=ReferenceState(vm,args.wan,args.lan); luci_window=None
    if args.luci_preparation:
        from luci_window import LuCIWindow
        luci_window=LuCIWindow(vm,reader,args.luci_preparation,args.luci_artifact,args.usign,requested+7200)
    options=dict(wan=args.wan,lan=args.lan,backend='ucode',samples=20,interval_seconds=args.interval_seconds,
                 minimum_passes=0,maintenance=True,wire_clients=str(original_wire))
    if args.plan:
        report.update(planReady=True,state='planned; no target contacted',samplesPerWindow=20,
            schedule=dict(forwarding='every window',dhcpRenew='initial activity and every four hours',
                          reconnect='initial activity and every six hours' if args.operation_mode=='recovery' else 'disabled in normal-operation mode',browser='initial activity and every six hours'),
            minimumDuration='last window start minus first window finish must cover requested duration',
            latency=plan_case('latency',profile,options,out/'example-raw.json'))
        vm.save();print(json.dumps({'planReady':True,'operationMode':args.operation_mode,'scope':report['scope'],'afterFaultAcceptance':False}));return 0
    clock_start=now(); first_window_end=None; current_wire=original_wire
    next_renew=next_reconnect=next_browser=0; recovery_gap=False; previous=None
    peer_guard=None

    def peer_check(label):
        if peer_guard is not None:
            report['peerProfile']['checks'].append(dict(label=label,proof=peer_guard.verify(label)))
            vm.save()

    def capture(label,**kwargs):
        checkpoints.capture(vm,label,**kwargs)
        if observe_duration:
            vm.check(label+' diagnostic activity evidence',not observation_activity_problems(checkpoints.report()))

    def child(kind,label,lock_fd):
        nonlocal current_wire
        options['wire_clients']=str(current_wire)
        directory=out/label; plan=plan_case(kind,profile,options,directory/'raw.json')
        event=dict(kind=kind,path=str(directory),complete=False);report['activities'].append(event);vm.save()
        peer_check(label+'-before')
        capture(label+'-before')
        result=activity_case(kind,plan,profile,directory,options,lock_fd,host_forwarding,event,vm.save)
        peer_check(label+'-after')
        capture(label+'-after')
        event.update(complete=result['complete'],sha256=fingerprint(directory/'result.json'))
        vm.check(label+' complete',event['complete'])
        if kind=='dhcp-renew': current_wire=directory/'raw.json'

    def state(label):
        nonlocal previous
        peer_check(label+'-before-read')
        current=reader.read(label)
        current=capture_sticky(vm,reader,label,current)
        peer_check(label+'-after-read')
        if previous is not None:
            for key in previous['snapshot']:
                if key not in ['rules','routes','links','vlans']:
                    vm.check(label+' stable '+key,current['snapshot'][key]==previous['snapshot'][key])
            vm.check(label+' continuous daemon identities',daemon_identities(current['daemons'])==daemon_identities(previous['daemons']))
            vm.check(label+' continuous platform identities',platform_identities(current['platform'])==platform_identities(previous['platform']))
            proof=kernel_proof(previous['snapshot'],current['snapshot'],previous['inventory'],current['inventory'],require_recreated=False)
            save_json(out/(label+'-kernel-proof.json'),proof)
        else:
            kernel_proof(current['snapshot'],current['snapshot'],current['inventory'],current['inventory'],require_recreated=False)
        previous=current;report['stateProved']=True;report['continuousIdentities']=True

    with target_lock(profile) as lock_fd:
        try:
            if managed_peer is not None:
                peer_guard=peer_guard_type(vm,managed_peer,lock_fd)
                peer_check('initial')
            vm.ownership()
            preflight=out/'browser-preflight'
            report['browserPreflight']=dict(path=str(preflight),complete=False)
            browser_command(browser_argv(args,profile,preflight,'browser-preflight.mjs'),preflight,
                out/'browser-preflight.stdout',out/'browser-preflight.stderr',120,report['browserPreflight'],vm.save)
            vm.check('browser ready before VM changes',report['browserPreflight']['complete'])
            vm.check('at least 5 GiB evidence storage available',shutil.disk_usage(out).free>=5*1024**3)
            vm.run('ucode-without-pending-config','test "$(uci get bm_agent.main.native)" = 0 && pending=$(uci changes) && test -z "$pending"')
            if luci_window is not None:
                peer_check('luci-apply-before');luci_window.apply();peer_check('luci-apply-after')
            capture('initial-passes')
            state('before')
            while True:
                index=len(report['windows']);label=f'window-{index:04d}'; directory=out/label
                peer_check(label+'-before')
                started=now();row=dict(path=str(directory),complete=False,startedElapsedSeconds=started-clock_start)
                report['windows'].append(row);vm.save()
                resource_proof={}
                if resource_selection is not None:
                    row['resourceReview']=dict(bookends=resource_proof)
                    try:
                        resource_proof['before']=capture_identity(vm,resource_selection,label+'-resource-before')
                    except Exception as error:
                        row['resourceReview']['captureError']=type(error).__name__+': '+str(error)
                        row['resourceReview']['check']=dict(verified=False,error='resource opening bookend unread/changed')
                        report['policyResourceVerdict']=assess_resources(series.report(),resource_selection,
                            resource_checks+[row['resourceReview']['check']],history=resource_history)
                        vm.save()
                        if args.continue_latency_only_failures:
                            report['resourceFailure']=dict(window=label,verdict=report['policyResourceVerdict'])
                            vm.check(label+' resource opening bookend valid',False)
                plan=plan_case('latency',profile,options,directory/'raw.json')
                result=run_case(plan,profile,directory,options,lock_descriptor=lock_fd)
                finished=now()
                peer_check(label+'-after')
                if first_window_end is None: first_window_end=finished
                row.update(complete=result['complete'],finishedElapsedSeconds=finished-clock_start,
                           resultSha256=fingerprint(directory/'result.json'))
                raw=json.loads((directory/'raw.json').read_text())
                if resource_selection is not None:
                    try:
                        resource_proof['after']=capture_identity(vm,resource_selection,label+'-resource-after')
                    except Exception as error:
                        row['resourceReview']['captureError']=type(error).__name__+': '+str(error)
                    checked=check_window(resource_selection,raw,resource_proof)
                    row['resourceReview']['check']=checked;resource_checks.append(checked)
                    # Persist definite resource failure before any ordinary raw
                    # validator can also reject the same unread process row.
                    report['policyResourceVerdict']=assess_resources(series.report(),resource_selection,resource_checks,history=resource_history)
                    row['policyResourceVerdict']=report['policyResourceVerdict']
                    vm.save()
                    if checked['verified'] is not True and args.continue_latency_only_failures:
                        report['resourceFailure']=dict(window=label,verdict=report['policyResourceVerdict'])
                        vm.check(label+' resource identity and footprint valid',False)
                summary=series.add(raw,recovery_gap=recovery_gap)
                save_json(directory/'endurance-summary.json',summary)
                if observe_duration:
                    vm.check(label+' diagnostic immutable inputs',
                        all(result.get(k) is True for k in ('sourceUnchanged','profileUnchanged','inputsUnchanged'))
                        and not result.get('error') and type(result.get('exitCode')) is int
                        and result['exitCode']==(0 if raw.get('complete') is True else 1)
                        and result.get('rawComplete') is (raw.get('complete') is True)
                        and result.get('complete') is (raw.get('complete') is True)
                        and result.get('summaryPassed') is (raw.get('complete') is True)
                        and result.get('state')==('passed' if raw.get('complete') is True else 'failed')
                        and result.get('rawSha256')==fingerprint(directory/'raw.json'))
                    observation=duration_observation(raw)
                    observation.update(path=str(directory),startedElapsedSeconds=row['startedElapsedSeconds'],
                        finishedElapsedSeconds=row['finishedElapsedSeconds'],rawSha256=result['rawSha256'],
                        resultSha256=row['resultSha256'],summarySha256=fingerprint(directory/'endurance-summary.json'))
                    report['budgetObservations'].append(observation)
                    if any(p['overBudget'] for p in observation['passes'].values()):report['overBudgetWindowCount']+=1
                del raw
                report['metrics']=series.report();report['elapsedSeconds']=finished-clock_start
                report['observedSeconds']=max(0,started-first_window_end)
                if resource_selection is not None:
                    resource_verdict=assess_resources(report['metrics'],resource_selection,resource_checks,history=resource_history)
                    row['policyResourceVerdict']=resource_verdict
                    report['policyResourceVerdict']=resource_verdict
                    resource_history.append(resource_verdict)
                    # Diagnostics retain both predicates in shadow mode. The
                    # continuation run enforces them at this exact window.
                    vm.save()
                if args.continue_latency_only_failures:
                    if resource_selection is None:
                        vm.check(label+' resource growth review not required',
                            report['metrics'].get('resourceGrowthReviewRequired') is False)
                    else:
                        if resource_verdict['earlyAbort'] or resource_verdict['failFast']:
                            report['resourceFailure']=dict(window=label,verdict=resource_verdict)
                        vm.check(label+' policy resource review not required',
                            not resource_verdict['earlyAbort'] and not resource_verdict['failFast'])
                if observe_duration:
                    vm.check(label+' diagnostic continuous evidence',
                        not observation_metrics_problems(report['metrics'],report['budgetObservations']))
                else:
                    vm.check(label+' continuous measurement',row['complete'] and not report['metrics']['problems'])
                state(label+'-state')
                capture(label+'-state-passes')
                vm.check(label+' activity measurements',not (observation_activity_problems(checkpoints.report())
                    if observe_duration else checkpoints.problems))
                if report['observedSeconds']>=requested: break
                elapsed=now()-clock_start;recovery_gap=False
                if elapsed>=next_renew:
                    child('dhcp-renew',label+'-renew',lock_fd);next_renew=now()-clock_start+4*3600
                if args.operation_mode=='recovery' and elapsed>=next_reconnect:
                    target=out/(label+'-reconnect');event=dict(kind='reconnect',path=str(target),complete=False)
                    report['activities'].append(event);vm.save()
                    peer_check(label+'-reconnect-before')
                    capture(label+'-reconnect-before')
                    argv=['--profile',args.profile,'--out',str(target),'--wire-clients',str(current_wire),
                          '--section',args.section,'--wan',str(args.wan),'--lan',str(args.lan),'--cycles','1','--maintenance']
                    with (out/(label+'-reconnect.log')).open('x') as log,contextlib.redirect_stdout(log):
                        code=RECONNECT(argv,lock_descriptor=lock_fd)
                    peer_check(label+'-reconnect-after')
                    result=json.loads((target/'result.json').read_text())
                    event.update(complete=code==0 and result['complete'] is True,sha256=fingerprint(target/'result.json'))
                    capture(label+'-reconnect-after',recovery=event['complete'])
                    vm.check(label+' reconnect fully restored',event['complete']);recovery_gap=True
                    next_reconnect=now()-clock_start+6*3600
                if elapsed>=next_browser:
                    target=out/(label+'-browser');event=dict(kind='browser',path=str(target),complete=False)
                    report['activities'].append(event);vm.save()
                    peer_check(label+'-browser-before')
                    capture(label+'-browser-before')
                    browser_command(browser_argv(args,profile,target),target,
                        out/(label+'-browser.stdout'),out/(label+'-browser.stderr'),600,event,vm.save,
                        after=lambda:peer_check(label+'-browser-after'))
                    capture(label+'-browser-after')
                    vm.check(label+' browser complete',event['complete']);next_browser=now()-clock_start+6*3600
                child('forwarding',label+'-forwarding',lock_fd)
                state(label+'-after-activities')
                capture(label+'-all-activities-after')
        except (Exception,KeyboardInterrupt) as error:
            report['error']=type(error).__name__+': '+str(error)
        finally:
            if luci_window is not None:
                try: luci_window.restore()
                except Exception as error: report['recoveryError']=type(error).__name__+': '+str(error)
            if managed_peer is not None:
                try: peer_check('final')
                except (Exception,KeyboardInterrupt) as error:
                    report['peerProfileError']=type(error).__name__+': '+str(error)
                    report.setdefault('error',report['peerProfileError'])
            report['elapsedSeconds']=now()-clock_start;report['metrics']=series.report()
            try:
                report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
                                          and report['wireSha256']==fingerprint(original_wire)
                                          and (host_forwarding is None or all(fingerprint(host_forwarding[k]['path'])==host_forwarding[k]['sha256']
                                              for k in ('pin','profilePin','forwardingPin','observationPin','authorityPin','pythonPin')))
                                          and (managed_peer is None or fingerprint(managed_peer['pin']['path'])==managed_peer['pin']['sha256']))
                if resource_selection is not None:
                    same_policy=policy_unchanged(resource_selection)
                    report['inputsUnchanged']=report['inputsUnchanged'] and same_policy
                    if not same_policy:report['resourceReviewInputError']='resource review policy changed at close'
            except Exception as error:
                report['provenanceError']=str(error)
                if resource_selection is not None:
                    report['inputsUnchanged']=False
                    report['resourceReviewInputError']='resource review policy/input unread at close'
            if resource_selection is not None:
                # Include an opening-bookend failure even if it prevented raw
                # collection. A tool failure without a resource check remains
                # an incomplete observation, not an invented resource verdict.
                checks=[entry['resourceReview']['check'] for entry in report['windows']
                    if 'check' in entry.get('resourceReview',{})]
                failures=[report['resourceReviewInputError']] if report.get('resourceReviewInputError') else []
                report['policyResourceVerdict']=assess_resources(report['metrics'],resource_selection,checks,
                    failures=failures,history=resource_history)
            report.update(final_verdict(report));report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
    keys=['complete','enduranceAccepted','operationMode','scope','afterFaultAcceptance','observedSeconds','error']
    if args.observe_budget_failures:keys+=['diagnosticOnly','observationComplete','overBudgetWindowCount']
    if args.continue_latency_only_failures:keys+=['continueLatencyOnlyFailures','latencyContinuationPolicy','observationComplete','overBudgetWindowCount']
    print(json.dumps({key:report.get(key) for key in keys}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
