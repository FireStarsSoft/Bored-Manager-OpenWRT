#!/usr/bin/env python3
"""Start, inspect or interrupt one persistent ucode endurance controller.

Only the isolated scale VM is allowed. Interruption targets the exact Python
controller through a pidfd; its normal finally blocks handle test cleanup.
This utility never kills QEMU or services and never resumes partial evidence.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import signal
import subprocess
import sys

from endurance import OPERATION_MODES, operation_scope, validate_operation_mode, verdict
from rig_cases import load_profile
from rig_runner import fingerprint, save_json
from resource_review import load_policy, validate_policy, assess_resources, policy_unchanged


def identity(pid):
    try:
        root=pathlib.Path('/proc')/str(pid)
        stat=(root/'stat').read_text().rsplit(')',1)[1].split()
        if stat[0]=='Z':return None
        return {'pid':pid,'startTime':int(stat[19]),'argv':[s.decode() for s in (root/'cmdline').read_bytes().split(b'\0') if s],
            'executable':str((root/'exe').resolve()),'uid':root.stat().st_uid,
            'bootId':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    except (FileNotFoundError,ProcessLookupError):return None


def interrupt(expected):
    """Open first, then recheck: a recycled numeric PID cannot be signalled."""
    if identity(expected['pid'])!=expected:raise ValueError('controller identity no longer matches')
    fd=os.pidfd_open(expected['pid'])
    try:
        if identity(expected['pid'])!=expected:raise ValueError('controller changed while opening pidfd')
        signal.pidfd_send_signal(fd,signal.SIGINT)
    finally:os.close(fd)


def source_snapshot(directory):
    directory=pathlib.Path(directory).resolve()
    manifest=directory/'source-hashes.json';files=json.loads(manifest.read_text())
    if not isinstance(files,dict) or not files:raise ValueError('nonempty frozen source manifest required')
    source=directory/'source'
    for name,wanted in files.items():
        file=(source/name).resolve()
        if not file.is_relative_to(source) or not file.is_file() or fingerprint(file)!=wanted:
            raise ValueError('source snapshot mismatch: '+name)
    script=source/'rig/endurance-window.py'
    if 'rig/endurance-window.py' not in files:raise ValueError('snapshot has no endurance controller')
    return script,{'manifest':str(manifest),'sha256':fingerprint(manifest),'scriptSha256':fingerprint(script)}


def describe(job):
    descriptor=json.loads((job/'job.json').read_text())
    mode=validate_operation_mode(descriptor.get('operationMode','recovery'))
    command=descriptor.get('command',[])
    revision=descriptor.get('contractRevision',16)
    if type(revision) is not int or revision<1:raise ValueError('job contract revision must be a positive integer')
    if type(command) is not list or any(type(arg) is not str for arg in command):
        raise ValueError('job command must contain argument strings')
    revision_options=[arg for arg in command if arg.startswith('--')
        and '--contract-rev'.startswith(arg.split('=',1)[0])]
    if any(arg!='--contract-rev' for arg in revision_options):
        raise ValueError('job contract revision option must use canonical separated spelling')
    if len(revision_options)>1:raise ValueError('job contract revision option repeated')
    selected_revision=16
    if '--contract-rev' in command:
        index=command.index('--contract-rev')
        if index+1>=len(command):raise ValueError('job contract revision value missing')
        value=command[index+1]
        if not value.isascii() or not value.isdecimal() or int(value)<1:
            raise ValueError('job contract revision command must be a positive integer')
        selected_revision=int(value)
    if selected_revision!=revision:raise ValueError('job contract revision command differs')
    host_pin=descriptor.get('hostForwarding')
    host_flags=('--host-forwarding-request','--host-forwarding-request-sha256')
    host_values=[]
    for arg in command:
        option=arg.split('=',1)[0]
        if arg.startswith('--') and any(flag.startswith(option) for flag in host_flags):
            if option not in host_flags or arg!=option:
                raise ValueError('job host forwarding option must use canonical unique spelling')
    for flag in host_flags:
        if command.count(flag)>1:
            raise ValueError('job host forwarding option must use canonical unique spelling')
        if flag in command:
            index=command.index(flag)
            if index+1>=len(command):raise ValueError('job host forwarding option value missing')
            host_values.append(command[index+1])
    if host_pin is not None or host_values:
        if (mode!='normal-operation' or type(host_pin) is not dict or len(host_values)!=2
                or host_values!=[host_pin.get('path'),host_pin.get('sha256')]
                or fingerprint(host_pin['path'])!=host_pin['sha256']):
            raise ValueError('job host forwarding pinned request differs')
    resource_selection=descriptor.get('resourceReview')
    resource_flags=('--resource-review-policy','--resource-review-policy-sha256')
    resource_values=[]
    for arg in command:
        option=arg.split('=',1)[0]
        if arg.startswith('--') and any(flag.startswith(option) for flag in resource_flags):
            if option not in resource_flags or arg!=option:
                raise ValueError('job resource review option must use canonical unique spelling')
    for flag in resource_flags:
        if command.count(flag)>1:raise ValueError('job resource review option repeated')
        if flag in command:
            index=command.index(flag)
            if index+1>=len(command):raise ValueError('job resource review value missing')
            resource_values.append(command[index+1])
    if resource_selection is not None or resource_values:
        if (mode!='normal-operation' or type(resource_selection) is not dict
                or set(resource_selection)!={'pin','policy'} or type(resource_selection['pin']) is not dict
                or set(resource_selection['pin'])!={'path','sha256'} or len(resource_values)!=2
                or resource_values!=[resource_selection['pin'].get('path'),resource_selection['pin'].get('sha256')]):
            raise ValueError('job resource review pinned input differs')
        validate_policy(resource_selection['policy'])
    if command.count('--operation-mode')>1:raise ValueError('job operation mode option repeated')
    selected='recovery'
    if '--operation-mode' in command:
        index=command.index('--operation-mode')
        if index+1>=len(command):raise ValueError('job operation mode value missing')
        selected=command[index+1]
    if validate_operation_mode(selected)!=mode:raise ValueError('job operation mode command differs')
    diagnostic=descriptor.get('observeBudgetFailures') is True
    if (command.count('--observe-budget-failures')!=int(diagnostic)
            or diagnostic and mode!='normal-operation'):
        raise ValueError('job diagnostic budget option differs')
    continuation=descriptor.get('continueLatencyOnlyFailures') is True
    flag='--continue-latency-only-failures'
    if any(arg.startswith('--') and flag.startswith(arg.split('=',1)[0]) and arg!=flag for arg in command):
        raise ValueError('job latency continuation option must use canonical spelling')
    if (command.count(flag)!=int(continuation)
            or continuation and (mode!='normal-operation' or diagnostic)
            or ('continueLatencyOnlyFailures' in descriptor and not continuation)
            or descriptor.get('latencyContinuationPolicy')!=('proved-duration-only-v1' if continuation else None)):
        raise ValueError('job latency continuation policy differs')
    expected=descriptor.get('controller')
    if not isinstance(expected,dict):
        return {'job':str(job),'running':False,'complete':False,'enduranceAccepted':False,
                'operationMode':mode,'contractRevision':revision,'scope':operation_scope(mode),'afterFaultAcceptance':False,
                'error':'launch did not persist a controller identity; inspect logs before starting another job'}
    argv=expected['argv']
    if (descriptor.get('kind')!='ucode-endurance' or expected.get('uid')!=os.geteuid()
            or len(argv)<2 or pathlib.Path(argv[1]).name!='endurance-window.py'
            or argv!=descriptor['command']):raise ValueError('not an owned endurance job descriptor')
    actual=identity(expected['pid']);running=actual==expected
    result_path=job/'run/result.json'
    result=json.loads(result_path.read_text()) if result_path.is_file() else {}
    if result and result.get('operationMode','recovery')!=mode:raise ValueError('job result operation mode differs')
    if result and (result.get('observeBudgetFailures') is True)!=diagnostic:
        raise ValueError('job result diagnostic budget option differs')
    if diagnostic and result and (result.get('diagnosticOnly') is not True
            or any(result.get(k) is not False for k in ('complete','enduranceAccepted','performanceAccepted'))):
        raise ValueError('diagnostic observation cannot claim acceptance')
    if result and ((result.get('continueLatencyOnlyFailures') is True)!=continuation
            or result.get('latencyContinuationPolicy')!=('proved-duration-only-v1' if continuation else None)):
        raise ValueError('job result latency continuation policy differs')
    if result and result.get('resourceReview')!=resource_selection:
        raise ValueError('job result resource review policy differs')
    if resource_selection is not None and result and result.get('finishedAt'):
        checks=[row['resourceReview']['check'] for row in result.get('windows',[])
            if 'check' in row.get('resourceReview',{})]
        failures=[result['resourceReviewInputError']] if result.get('resourceReviewInputError') else []
        history=[row['policyResourceVerdict'] for row in result.get('windows',[]) if 'policyResourceVerdict' in row]
        if result.get('policyResourceVerdict')!=assess_resources(result.get('metrics',{}),resource_selection,checks,
                failures=failures,history=history):
            raise ValueError('job result policy resource verdict differs')
    if continuation and result:
        strict=verdict(result)
        coverage=verdict({**result,'observeBudgetFailures':True})
        if (result.get('diagnosticOnly') is True
                or type(result.get('overBudgetWindowCount')) is not int or result['overBudgetWindowCount']<0
                or any(result.get(k) is not strict[k] for k in ('complete','enduranceAccepted'))
                or result.get('observationComplete') is not coverage['observationComplete']
                or not strict['complete'] and result.get('performanceAccepted') is True):
            raise ValueError('job result latency continuation claims differ from strict verdict or coverage')
    if mode=='normal-operation' and result and (result.get('scope')!=operation_scope(mode) or result.get('afterFaultAcceptance') is not False):
        raise ValueError('job ordinary scope differs')
    value={'job':str(job),'target':'bm-scale-s500','ssh':'127.0.0.1:2222','running':running,
        'complete':result.get('complete',False),'enduranceAccepted':result.get('enduranceAccepted',False),
        'operationMode':mode,'contractRevision':revision,'scope':operation_scope(mode),'afterFaultAcceptance':False,
        'observedSeconds':result.get('observedSeconds'), 'elapsedSeconds':result.get('elapsedSeconds'),
        'windows':len(result.get('windows',[])), 'activities':result.get('activityCounts'),
        'error':result.get('error'), 'lastRead':(result.get('runs') or [{}])[-1].get('label'),
        'controller':expected,'resultSha256':fingerprint(result_path) if result_path.is_file() else None}
    if not running and not result.get('finishedAt'):value['error']='controller unavailable without a final report; inspect retained logs'
    if diagnostic:value.update(diagnosticOnly=True,performanceAccepted=False,
        observationComplete=result.get('observationComplete',False),overBudgetWindowCount=result.get('overBudgetWindowCount',0))
    if continuation:value.update(continueLatencyOnlyFailures=True,latencyContinuationPolicy='proved-duration-only-v1',
        observationComplete=result.get('observationComplete',False),overBudgetWindowCount=result.get('overBudgetWindowCount',0))
    if resource_selection is not None:
        try:unchanged=policy_unchanged(resource_selection)
        except OSError:unchanged=False
        # A changed policy prevents qualification, but must never prevent an
        # owned controller from receiving SIGINT and running existing cleanup.
        value.update(resourceReview=resource_selection,policyInputUnchanged=unchanged,
            policyResourceVerdict=result.get('policyResourceVerdict'),resourceFailure=result.get('resourceFailure'))
    return value


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['start','status','stop'])
    parser.add_argument('--job',required=True)
    for name in ['snapshot','profile','wire-clients','node','browser']:parser.add_argument('--'+name)
    for name in ['luci-preparation','luci-artifact','usign']:parser.add_argument('--'+name)
    parser.add_argument('--peer-profile')
    parser.add_argument('--peer-profile-sha256')
    parser.add_argument('--host-forwarding-request')
    parser.add_argument('--host-forwarding-request-sha256')
    parser.add_argument('--resource-review-policy')
    parser.add_argument('--resource-review-policy-sha256')
    parser.add_argument('--operation-mode',choices=OPERATION_MODES,default='recovery')
    parser.add_argument('--observe-budget-failures',action='store_true',
        help='start normal-operation resource diagnostics; never performance/endurance acceptance')
    parser.add_argument('--continue-latency-only-failures',action='store_true',
        help='fresh normal-operation only; proved latency failures still fail strict acceptance')
    parser.add_argument('--hours',type=int,default=24)
    parser.add_argument('--smoke-minutes',type=int)
    parser.add_argument('--interval-seconds',type=int,default=32)
    parser.add_argument('--contract-rev',type=int,default=16,
        help='expected browser/agent contract revision; defaults to16')
    parser.add_argument('--wsl-distro',default='Ubuntu')
    parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args(argv);job=pathlib.Path(args.job).resolve()
    if args.contract_rev<1:parser.error('--contract-rev must be a positive integer')
    if args.observe_budget_failures and (args.action!='start' or args.operation_mode!='normal-operation'):
        parser.error('--observe-budget-failures requires start --operation-mode normal-operation')
    if args.continue_latency_only_failures and (args.action!='start' or args.operation_mode!='normal-operation' or args.observe_budget_failures):
        parser.error('--continue-latency-only-failures requires start normal-operation and excludes --observe-budget-failures')
    if bool(args.peer_profile) != bool(args.peer_profile_sha256):
        parser.error('--peer-profile and --peer-profile-sha256 are required together')
    if bool(args.host_forwarding_request) != bool(args.host_forwarding_request_sha256):
        parser.error('--host-forwarding-request and --host-forwarding-request-sha256 are required together')
    if bool(args.resource_review_policy) != bool(args.resource_review_policy_sha256):
        parser.error('--resource-review-policy and --resource-review-policy-sha256 are required together')
    if args.resource_review_policy and (args.action!='start' or args.operation_mode!='normal-operation'):
        parser.error('--resource-review-policy requires start --operation-mode normal-operation')
    if args.host_forwarding_request and args.operation_mode!='normal-operation':
        parser.error('--host-forwarding-request requires explicit --operation-mode normal-operation')
    if sys.platform!='linux' or os.geteuid()!=0:parser.error('root Linux/WSL required')
    if args.action!='start':
        value=describe(job)
        if args.action=='stop':
            if not value['running']:parser.error('controller is not running; no signal sent')
            interrupt(value['controller'])
            value['stopRequested']=True
            save_json(job/'stop-request.json',{'at':dt.datetime.now(dt.timezone.utc).isoformat(),'controller':value['controller']})
            value['note']='SIGINT sent to the controller; poll status to confirm cleanup and exit'
        print(json.dumps(value));return 0
    for name in ['snapshot','profile','wire_clients','node','browser']:
        if not getattr(args,name):parser.error('--'+name.replace('_','-')+' is required for start')
    if not args.maintenance:parser.error('start requires --maintenance for isolated DHCP/reconnect/traffic')
    if not 1<=args.hours<=24 or not 1<=args.interval_seconds<=60 or args.smoke_minutes is not None and not 1<=args.smoke_minutes<=60:
        parser.error('hours 1..24, interval 1..60 and smoke minutes 1..60 required')
    profile=load_profile(args.profile)
    if profile['role']!='scale':parser.error('only bm-scale-s500 127.0.0.1:2222')
    script,source=source_snapshot(args.snapshot)
    resource_selection=None
    if args.resource_review_policy:
        resource_selection=load_policy(args.resource_review_policy,args.resource_review_policy_sha256,args.operation_mode)
    host_forwarding=None
    if args.host_forwarding_request:
        from endurance_host_forwarding import load_request
        host_forwarding=load_request(args.host_forwarding_request,args.host_forwarding_request_sha256,profile,args.operation_mode)
        if host_forwarding['request']['executionHold'] is not False:parser.error('host forwarding request HOLD')
    if job.is_relative_to(script.parent.parent) or job.is_relative_to(pathlib.Path(__file__).resolve().parent.parent):
        parser.error('job evidence must be outside source repositories')
    wire=pathlib.Path(args.wire_clients).resolve()
    if not wire.is_file():parser.error('real DHCP evidence required')
    managed_peer=None
    if args.peer_profile:
        from peer_profile import load_managed_profile
        loader=load_managed_profile
        if args.operation_mode=='normal-operation':
            from peer_profile import load_ordinary_profile
            loader=load_ordinary_profile
        managed_peer=loader(args.peer_profile,args.peer_profile_sha256,profile)
    command=[sys.executable,str(script),'--profile',profile['profilePath'],'--out',str(job/'run'),
        '--wire-clients',str(wire),'--wan','500','--lan','1000','--hours',str(args.hours),
        '--operation-mode',args.operation_mode,'--interval-seconds',str(args.interval_seconds),
        '--contract-rev',str(args.contract_rev),'--node',args.node,'--browser',args.browser,
        '--wsl-distro',args.wsl_distro,'--maintenance']
    if args.smoke_minutes is not None:command+=['--smoke-minutes',str(args.smoke_minutes)]
    if args.observe_budget_failures:command+=['--observe-budget-failures']
    if args.continue_latency_only_failures:command+=['--continue-latency-only-failures']
    if resource_selection is not None:
        command+=['--resource-review-policy',resource_selection['pin']['path'],
            '--resource-review-policy-sha256',resource_selection['pin']['sha256']]
    if host_forwarding is not None:
        command+=['--host-forwarding-request',host_forwarding['pin']['path'],
                  '--host-forwarding-request-sha256',host_forwarding['pin']['sha256']]
    if managed_peer is not None:
        command+=['--peer-profile',managed_peer['pin']['path'],'--peer-profile-sha256',managed_peer['pin']['sha256']]
    compat=[args.luci_preparation,args.luci_artifact,args.usign]
    if any(compat) and not all(compat):parser.error('all three temporary LuCI window inputs are required together')
    if all(compat):
        for name in ['luci-preparation','luci-artifact','usign']:
            command+=['--'+name,str(pathlib.Path(getattr(args,name.replace('-','_'))).resolve())]
    job.mkdir(parents=True,exist_ok=False,mode=0o700)
    descriptor={'schema':1,'kind':'ucode-endurance','command':command,'source':source,
        'operationMode':args.operation_mode,'contractRevision':args.contract_rev,
        'scope':operation_scope(args.operation_mode),'afterFaultAcceptance':False,
        'profileSha256':fingerprint(args.profile),'wireSha256':fingerprint(wire),
        'startedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'controller':None}
    if managed_peer is not None:descriptor['peerProfile']=managed_peer['pin']
    if host_forwarding is not None:descriptor['hostForwarding']=host_forwarding['pin']
    if resource_selection is not None:descriptor['resourceReview']=resource_selection
    if args.observe_budget_failures:descriptor.update(observeBudgetFailures=True,diagnosticOnly=True)
    if args.continue_latency_only_failures:
        descriptor.update(continueLatencyOnlyFailures=True,latencyContinuationPolicy='proved-duration-only-v1')
    save_json(job/'job.json',descriptor)
    with (job/'stdout.log').open('xb') as stdout,(job/'stderr.log').open('xb') as stderr:
        child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True,
                               env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
    try:
        current=identity(child.pid)
        if current is None or current['argv']!=command:raise RuntimeError('controller did not acquire expected process identity')
        descriptor['controller']=current;save_json(job/'job.json',descriptor)
    except BaseException:
        # This Popen handle is ours even if persistence failed. SIGINT reaches
        # the controller's own recovery, never an unrelated PID or VM process.
        if child.poll() is None:child.send_signal(signal.SIGINT)
        raise
    print(json.dumps({'job':str(job),'started':True,'pid':child.pid,'target':'bm-scale-s500','ssh':'127.0.0.1:2222',
                      'operationMode':args.operation_mode,'contractRevision':args.contract_rev,
                      'scope':operation_scope(args.operation_mode),'afterFaultAcceptance':False,
                      'note':'started is not an acceptance result; inspect status and run/result.json'}))
    return 0


if __name__=='__main__':raise SystemExit(main())
