#!/usr/bin/env python3
"""Temporarily profile live ucode phases during forwarding, then restore exact code."""
import argparse
import errno
import json
import math
import os
import pathlib
import statistics
import time
import contextlib
import re
import shlex
import copy
import runpy
import signal

from daemon_profile import validate_rows, validate_attribution, LOG_LIMIT, KINDS, validate_ppp_attribution
from daemon_profile_window import DaemonProfileWindow, SOURCES, PPP_SOURCES
from lab_session import LabSession
from network_recovery import kernel_proof, platform_identities
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute, fingerprint, run_case, save_json, source_hashes, target_lock, verify_target_lock
from scale_state import ReferenceState, PendingWorkload, SNAPSHOTS
from context_profile import topology_inputs
from topology_state import TopologyState
from topology_clients import TopologyClients
from topology_owned_boot import TopologyOwnedBoot, OriginalPeerMeasurementOwner
from flow_batch import run_batch


def target_lock_closed(descriptor):
    """Closure only for the same descriptor already verified by the owner scope."""
    if type(descriptor) is not int or descriptor < 3:
        return False
    try:
        os.fstat(descriptor)
    except OSError as error:
        return error.errno == errno.EBADF
    except (OverflowError, ValueError):
        return False
    return False


class StandaloneProfileBudget:
    """One absolute clock; a caught alarm never grants another dispatch."""
    active_seconds=1320
    closing_seconds=120
    child_cleanup_seconds=10  # Existing rig_runner.execute TERM/wait reserve.
    apply_seconds=60  # Existing LabSession.run timeout for profile-apply.

    def __init__(self,clock=None):
        self.clock=clock or time.monotonic
        self.started=self.clock();self.active_end=self.started+self.active_seconds
        self.absolute_end=self.active_end+self.closing_seconds
        self.closing_end=None;self.failure=None

    def refuse(self,label):
        self.failure=self.failure or label
        raise TimeoutError('standalone profiler deadline: '+label)

    def remaining(self,label,*,reserve=0):
        end=self.active_end if self.closing_end is None else self.closing_end
        left=end-self.clock()-reserve
        if left<=0:self.refuse(label)
        return left

    def timeout(self,seconds,label,*,reserve=0):
        if type(seconds) not in (int,float) or not math.isfinite(seconds) or seconds<=0:
            raise ValueError('positive finite dispatch timeout required')
        return min(seconds,self.remaining(label,reserve=reserve))

    def before_apply(self):
        now=self.clock()
        if (self.closing_end is not None or self.active_end-now<self.apply_seconds
                or self.absolute_end-max(now,self.active_end)<self.closing_seconds):
            self.refuse('insufficient apply and restoration reserve')

    def begin_closing(self):
        if self.closing_end is None:
            now=self.clock()
            if now>=self.active_end:self.failure=self.failure or 'active deadline expired'
            self.closing_end=min(now+self.closing_seconds,self.absolute_end)
            # Align the existing backend alarm with this absolute closing fence.
            left=self.closing_end-now
            signal.setitimer(signal.ITIMER_REAL,max(left,0.000001))

    def receipt(self):
        now=self.clock()
        if now>=self.absolute_end or self.closing_end is not None and now>=self.closing_end:
            self.failure=self.failure or 'closing deadline expired'
        elif self.closing_end is None and now>=self.active_end:
            self.failure=self.failure or 'active deadline expired'
        return dict(activeSeconds=self.active_seconds,closingSeconds=self.closing_seconds,
            watchdogSeconds=1500,elapsedSeconds=now-self.started,closingStarted=self.closing_end is not None,
            startedMonotonic=self.started,activeDeadlineMonotonic=self.active_end,
            absoluteDeadlineMonotonic=self.absolute_end,closingDeadlineMonotonic=self.closing_end,
            deadlineError=self.failure,absoluteMonotonic=True)


@contextlib.contextmanager
def standalone_profile_scope(vm,lock,report,budget):
    """Scope existing session dispatches and backend alarm, without a new owner."""
    if budget is None:
        yield None
        return
    backend=runpy.run_path(str(RIG/'backend-window.py'))
    original_run,original_console=vm.run,vm.console
    saved={key:vm.__dict__.get(key) for key in ('run','console')}
    present={key:key in vm.__dict__ for key in saved}

    def guard(label):
        budget.remaining(label)
        verify_target_lock(vm.profile,lock);vm.ownership()
        budget.remaining(label)

    def run(label,command,data=b'',timeout=60,expected=0):
        guard(label)
        if label=='profile-apply':budget.before_apply()
        seconds=budget.timeout(timeout,label)
        result=original_run(label,command,data,timeout=seconds,expected=expected)
        guard(label+'-closing')
        return result

    def console(command,label,seconds=180,max_bytes=None,*,before_send=None):
        if before_send is not None and not callable(before_send):
            raise ValueError('console before-send fence must be callable')
        guard(label)
        def before():
            if before_send is not None:before_send()
            guard(label+'-before-send')
        result=original_console(command,label,seconds=budget.timeout(seconds,label),
            max_bytes=max_bytes,before_send=before)
        guard(label+'-closing')
        return result

    entered=False
    try:
        with backend['measurement_process_scope'](budget.remaining('session-start'),'scale',cleanup_seconds=120):
            vm.run,vm.console=run,console
            entered=True
            yield budget
    except TimeoutError as error:
        if not entered:raise
        # The backend also refuses a swallowed first alarm at scope exit.
        budget.failure=budget.failure or str(error)
        report['error']=report.get('error') or str(error)
        report['complete']=False
    finally:
        for key in saved:
            if present[key]:setattr(vm,key,saved[key])
            else:vm.__dict__.pop(key,None)
        report['standaloneBounds']=budget.receipt()
        if budget.failure:
            report['deadlineError']=budget.failure;report['complete']=False
        vm.save()


def bounded_forwarding_executor(vm,lock,budget):
    """Recheck immediately before Popen; keep existing owned execute cleanup."""
    def bounded(argv,output,error_output,timeout,mode,role,cwd=None):
        budget.remaining('forwarding-before-ownership',reserve=budget.child_cleanup_seconds)
        verify_target_lock(vm.profile,lock);vm.ownership()
        seconds=budget.timeout(timeout,'forwarding-dispatch',reserve=budget.child_cleanup_seconds)
        result=execute(argv,output,error_output,seconds,mode,role,cwd)
        verify_target_lock(vm.profile,lock);vm.ownership()
        budget.remaining('forwarding-return')
        return result
    return bounded


class TopologyProfileContext:
    """Same-process current topology/client lease; never import a saved owner."""
    def __init__(self,vm,reader,clients,owner,lock,guard):
        if (type(reader) is not TopologyState or type(clients) is not TopologyClients or reader.vm is not vm
            or type(owner) not in (TopologyOwnedBoot,OriginalPeerMeasurementOwner) or owner.vm is not vm or not callable(guard)
            or reader.plan['variant'] not in ('multi','mixed') or clients.plan!=reader.plan):
            raise ValueError('current owned MULTI/MIXED profiler context required')
        self.vm,self.reader,self.clients,self.owner,self.lock,self.guard=vm,reader,clients,owner,lock,guard
        self.expected=copy.deepcopy([entry['identity'] for entry in clients.report.get('clients',[])])
        self.check('daemon-profile-context')

    def check(self,label):
        verify_target_lock(self.vm.profile,self.lock);self.guard(label);self.owner.verify(label,require_qualified=True)
        journal=self.clients.report
        if (journal.get('prepared') is not True or journal.get('restored') is not False
            or any(row.get('state')!='ready' for row in journal.get('clients',[]))
            or [row['identity'] for row in journal.get('clients',[])]!=self.expected
            or len(self.expected)!=1000 or self.reader.plan['expected']['lan']!=1000):
            raise ValueError('current topology client journal changed/unread')
        path=self.clients.directory/'ownership.json'
        if path.is_symlink() or not path.is_file() or json.loads(path.read_bytes())!=journal:
            raise ValueError('current topology client journal pin differs')

    def forward(self,state,report,save):
        self.check('daemon-profile-before-forwarding')
        if state['clients']!=self.expected:raise ValueError('profiler current clients differ from owned journal')
        run_batch(state['clients'],report,save)
        self.check('daemon-profile-after-forwarding')
        if report.get('complete') is not True:raise ValueError('topology profiler forwarding incomplete')


@contextlib.contextmanager
def diagnostic_session(profile,out,report,managed):
    """Keep the current owner object; scope only its evidence and temp names."""
    if managed is None:
        yield LabSession(profile,out,report)
        return
    managed.check('daemon-profile-session-before')
    vm=managed.vm
    saved={key:getattr(vm,key) for key in ('out','report','stamp','remote')}
    stamp=str(time.time_ns())
    try:
        vm.out,vm.report,vm.stamp,vm.remote=out,report,stamp,'/tmp/bm-rig-transition-'+stamp
        report.update(remote=vm.remote,checks=[],runs=[])
        yield vm
    finally:
        for key,value in saved.items():setattr(vm,key,value)
        managed.check('daemon-profile-session-after')


def read_attribution_log(vm,name):
    if name not in (*KINDS,'ppp') or not re.fullmatch('/tmp/bm-rig-transition-[0-9]+',vm.remote):raise ValueError('known profile log required')
    body=r'''
import { open,lstat } from 'fs';
let path='PATH',before=lstat(path),file=null,body='';
function stamp(s){return s ? [s.type,s.mode,s.uid,s.gid,s.nlink,s.inode,s.dev,s.size,s.mtime,s.ctime] : null;}
try {
 if(!before || before.type!='file' || before.mode!=0o600 || before.uid!=0 || before.gid!=0 || before.nlink!=1 || type(before.inode)!='int' || before.inode<=0 || before.size>2097152)die('profile log metadata/cap');
 file=open(path,'r');if(file==null)die('profile log open');
 for(let n=0;n<257;n++){let part=file.read(min(8192,2097153-length(body)));if(part===null || part==='')break;body+=part;if(length(body)>2097152)break;}
 file.close();file=null;print(body);
 if(length(body)!=before.size || length(body)>2097152 || sprintf('%J',stamp(before))!=sprintf('%J',stamp(lstat(path))))die('profile log changed/capped');
} catch(e){if(file!=null)file.close();warn('profile log read refused\n');exit(1);}
'''.replace('PATH',vm.remote+'/'+name+'.jsonl')
    got=vm.run('profile-log-'+name,'ucode -',body.encode(),timeout=25,expected=None)
    local=vm.out/(name+'.jsonl');local.write_bytes(got.stdout)
    if got.returncode!=0 or got.stderr or len(got.stdout)>LOG_LIMIT:raise ValueError('profile log raw read refused '+name)
    return got.stdout


def topology_equal(before,after):
    """Forwarding may run between reads; topology identity must not drift."""
    return all(before[key]==after[key] for key in ('boot','clients','kernel','state'))


def reference_equal(before,after):
    """Compare routing/sticky identity, allowing live ages and counters to move."""
    keys={'sessions':('section','ip','table','device','vlan','pool','mac'),
        'assignments':('ip','mac','wan','wanIp','table','pref','assignedAt')}
    return all(sorted(tuple(row[key] for key in fields) for row in before[kind])==
        sorted(tuple(row[key] for key in fields) for row in after[kind]) for kind,fields in keys.items())


def collect_ppp_attribution(vm,window,report):
    raw=read_attribution_log(vm,'ppp')
    report['attributionLogPins']={'ppp':dict(path=str(vm.out/'ppp.jsonl'),sha256=fingerprint(vm.out/'ppp.jsonl'))}
    report['profiles']=validate_ppp_attribution(raw,run_id=window.run_id,epoch=window.bound_epoch,
        window=(report.get('windowStartMs'),report.get('windowEndMs')))
    if report['profiles']['failedCalls'] or report['profiles']['unreadCalls']:
        raise ValueError('PPP diagnostic retained failed or unread calls')


def collect_attribution(vm,window,report):
    # Retain every channel even if an earlier log refuses or the join fails.
    logs={};errors=[]
    for kind in KINDS:
        try:logs[kind]=read_attribution_log(vm,kind)
        except Exception as error:errors.append(kind+': '+str(error))
    report['attributionLogPins']={kind:dict(path=str(vm.out/(kind+'.jsonl')),sha256=fingerprint(vm.out/(kind+'.jsonl')))
        for kind in KINDS if (vm.out/(kind+'.jsonl')).is_file()}
    if errors:raise ValueError('; '.join(errors))
    report['profiles']=validate_attribution(logs,run_id=window.run_id,epoch=window.bound_epoch,
        window=(report.get('windowStartMs'),report.get('windowEndMs')),expected_instances=report.get('expectedInstances'))


def main(argv=None,*,managed=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--wire-clients')
    parser.add_argument('--pass-attribution',action='store_true')
    parser.add_argument('--ppp-pass-attribution',action='store_true',help='opt-in PPP phases; standalone pass attribution only; overhead included')
    parser.add_argument('--current-guard');parser.add_argument('--current-guard-sha256')
    parser.add_argument('--topology');parser.add_argument('--wire-directory')
    parser.add_argument('--rounds',type=int,default=2);parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args(argv);profile=load_profile(args.profile)
    if bool(args.topology)!=bool(args.wire_directory):parser.error('topology and wire-directory required together')
    if args.ppp_pass_attribution and (not args.pass_attribution or args.topology or managed is not None):
        parser.error('PPP phases require standalone --pass-attribution, no topology owner')
    topology=topology_inputs(args.topology,args.wire_directory) if args.topology else None
    if topology is None and (not args.wire_clients or managed is not None):parser.error('default reference mode requires wire-clients and no topology owner')
    if topology is not None and (not args.pass_attribution or args.wire_clients or type(managed) is not TopologyProfileContext):
        parser.error('topology attribution requires the current same-process owner, paired inputs and no generic wire-clients')
    if profile['role']!='scale' or not args.maintenance or os.geteuid()!=0 or not 1<=args.rounds<=2:
        parser.error('isolated scale VM, root, --maintenance and 1..2 rounds required')
    out=pathlib.Path(args.out).resolve();wire=pathlib.Path(args.wire_clients).resolve() if args.wire_clients else None
    if out.is_relative_to(RIG.parent) or wire is not None and not wire.is_file():parser.error('new external evidence and actual DHCP input required')
    if topology is not None:
        managed.check('daemon-profile-inputs')
        if managed.vm.profile!=profile or managed.reader.plan!=topology[0] or managed.reader.proofs!=topology[1]:
            raise ValueError('profiler current topology/source inputs differ')
    if bool(args.current_guard)!=bool(args.current_guard_sha256):parser.error('paired current guard data and SHA required')
    if args.current_guard and (not args.pass_attribution or managed is not None):parser.error('current guard requires standalone pass attribution')
    budget=StandaloneProfileBudget() if args.pass_attribution and managed is None else None
    current_guard=None
    if args.current_guard:
        from profile_current_guard import CurrentOperationalGuard
        current_guard=CurrentOperationalGuard(args.current_guard,args.current_guard_sha256)
    selected_sources={**SOURCES,**PPP_SOURCES} if args.ppp_pass_attribution else SOURCES
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],ssh='127.0.0.1:2222',
        scope='temporary live ucode instrumentation and daemon restart; overhead included; not performance acceptance',
        toolHashes=source_hashes(),productHashes={name:fingerprint(path) for name,path in selected_sources.items()},
        profileSha256=fingerprint(args.profile),wireSha256=fingerprint(wire) if wire else None,children=[])
    if args.pass_attribution:report.update(passAttribution=True,diagnosticOnly=True,performanceAccepted=False,enduranceAccepted=False,
        expectedInstances=['rig_clients'])
    if args.ppp_pass_attribution:report.update(pppPhaseDiagnostic=True,cpuUnit='kernel ticks; CLK_TCK not inferred')
    if topology is not None:report.update(topology=topology[0],topologyInputs=topology[2],expectedContextLeases=topology[0]['expected']['dhcp'],
        expectedInstances=[lan['instance'] for lan in topology[0]['lans'] if lan['dhcpClients']])
    before=None;baseline=None;platform=None;body_complete=False
    def stable(label):
        until=time.monotonic()+180;attempt=0
        while True:
            try:return reader.read(label+'-'+str(attempt))
            except (PendingWorkload,ValueError) as error:
                if args.pass_attribution and not isinstance(error,PendingWorkload):raise
                if time.monotonic()>=until:raise
                attempt+=1;time.sleep(2)
    def clock(label):
        return float(vm.read(label,"ucode -e 'let t=clock(true); printf(\"%.3f\", t[0]*1000+t[1]/1000000);'"))
    def snapshots(label):
        return {key:vm.read(label+'-'+key,SNAPSHOTS[key]).decode() for key in
            ('boot','config','packages','firmware','module','native','luci','networkInit','nft','publishers')}
    lease=target_lock(profile) if managed is None else contextlib.nullcontext(managed.lock)
    with lease as lock,diagnostic_session(profile,out,report,managed) as vm,standalone_profile_scope(vm,lock,report,budget):
        reference=ReferenceState(vm,500,1000)
        reader=reference if topology is None else managed.reader
        window=(DaemonProfileWindow(vm,attribution=True,ppp=True) if args.ppp_pass_attribution else
            DaemonProfileWindow(vm,attribution=True) if args.pass_attribution else DaemonProfileWindow(vm))
        try:
            if managed is not None:managed.check('daemon-profile-before')
            vm.ownership();before=stable('before')
            if args.pass_attribution:
                baseline=snapshots('profile-baseline');platform=platform_identities(reference.processes('profile-baseline-platform',True))
            if budget is not None:budget.before_apply()
            if current_guard is not None:
                current_guard.collect(vm,lock,budget,'before');budget.before_apply()
            window.apply(before['snapshot']['boot'] if topology is None else before['boot'])
            warmed=stable('profile-ready')
            if topology is None:
                report['warmupKernelProof']=kernel_proof(before['snapshot'],warmed['snapshot'],before['inventory'],warmed['inventory'],require_recreated=False)
                if args.pass_attribution:vm.check('reference mappings unchanged after diagnostic restart',reference_equal(before['inventory'],warmed['inventory']))
            else:
                managed.check('daemon-profile-warmed')
                vm.check('owned topology unchanged after diagnostic restart',topology_equal(before,warmed))
            if args.pass_attribution:
                report['instrumentedEpoch']=window.bind_epoch()
                vm.check('platform unchanged after diagnostic restart',platform==platform_identities(reference.processes('profile-ready-platform',True)))
            report['windowStartMs']=clock('window-start')
            options=dict(wan=500,lan=1000,maintenance=True,wire_clients=str(wire))
            for index in range(args.rounds):
                if args.pass_attribution:window.verify_epoch('round-'+str(index+1)+'-before')
                directory=out/('forwarding-'+str(index+1))
                if topology is None:
                    plan=plan_case('forwarding',profile,options,directory/'raw.json')
                    if budget is not None:
                        plan['timeoutSeconds']=budget.timeout(plan['timeoutSeconds'],'forwarding-plan',reserve=budget.child_cleanup_seconds)
                        result=run_case(plan,profile,directory,options,executor=bounded_forwarding_executor(vm,lock,budget),lock_descriptor=lock)
                    else:result=run_case(plan,profile,directory,options,lock_descriptor=lock)
                else:
                    directory.mkdir(mode=0o700);current=stable('round-'+str(index+1)+'-before')
                    vm.check('owned topology stable before forwarding',topology_equal(before,current))
                    result={};report['currentForwarding']=result
                    managed.forward(current,result,vm.save)
                    closing=stable('round-'+str(index+1)+'-after')
                    vm.check('owned topology stable after forwarding',topology_equal(current,closing))
                    save_json(directory/'result.json',result)
                report['children'].append(dict(path=str(directory),complete=result['complete'],sha256=fingerprint(directory/'result.json')));vm.save()
                if not result['complete']:raise ValueError('forwarding did not complete')
                if args.pass_attribution:window.verify_epoch('round-'+str(index+1)+'-after')
            report['windowEndMs']=clock('window-end')
            body_complete=True
        except (Exception,KeyboardInterrupt) as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            if budget is not None:budget.begin_closing()
            try:window.restore()
            except Exception as error:report['restoreError']=str(error);report['complete']=False
            if current_guard is not None and current_guard.phases.get('before',{}).get('admission') is True:
                try:current_guard.collect(vm,lock,budget,'after',window=window)
                except Exception as error:report['currentGuardError']=str(error);report['complete']=False
            if window.state.get('applied'):
                try:
                    if args.ppp_pass_attribution:collect_ppp_attribution(vm,window,report)
                    elif args.pass_attribution:collect_attribution(vm,window,report)
                    else:
                        collect_legacy(vm,out,report)
                except Exception as error:report['collectionError']=str(error);report['complete']=False
            if before is not None:
                try:
                    after=stable('restored')
                    if args.pass_attribution:
                        closing=snapshots('profile-restored')
                        for key in baseline or {}:vm.check('unchanged after restoration '+key,baseline[key]==closing[key])
                        vm.check('platform unchanged after restoration',platform==platform_identities(reference.processes('profile-restored-platform',True)))
                        if managed is None:vm.check('reference mappings restored',reference_equal(before['inventory'],after['inventory']))
                        if managed is not None:
                            managed.check('daemon-profile-restored')
                            vm.check('owned topology restored',topology_equal(before,after))
                    else:
                        for key in ['boot','config','packages','firmware','module','native','luci','networkInit','nft','publishers','pids']:
                            vm.check('unchanged after restoration '+key,before['snapshot'][key]==after['snapshot'][key])
                    if topology is None:
                        report['restoredKernelProof']=kernel_proof(before['snapshot'],after['snapshot'],before['inventory'],after['inventory'],require_recreated=False)
                except Exception as error:report['stateRestoreError']=str(error);report['complete']=False
            try:
                report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['productHashes']=={name:fingerprint(path) for name,path in selected_sources.items()}
                    and report['profileSha256']==fingerprint(args.profile) and (report['wireSha256']==fingerprint(wire) if wire else report['topologyInputs']==topology_inputs(args.topology,args.wire_directory)[2]))
            except Exception as error:
                report['inputsUnchanged']=False;report['inputClosingError']=str(error)
            if budget is not None:
                report['standaloneBounds']=budget.receipt()
                if budget.failure:report['deadlineError']=budget.failure
            report['complete']=(body_complete and not any(report.get(k) for k in ('error','restoreError','collectionError','stateRestoreError','inputClosingError','deadlineError','currentGuardError'))
                and report['inputsUnchanged'] and window.state['restored'] and window.state['watchdogExited'])
            vm.save()
    if current_guard is not None:current_guard.finish(vm,budget,target_lock_closed(lock))
    print(json.dumps({k:report.get(k) for k in ['complete','acceptance','error','restoreError','collectionError','stateRestoreError']}))
    return 0 if report['complete'] else 1


def collect_legacy(vm,out,report):
                    report['profiles']={}
                    for name in ['context','instance','adopt']:
                        raw=vm.read('profile-log-'+name,'cat '+vm.remote+'/'+name+'.jsonl')
                        (out/(name+'.jsonl')).write_bytes(raw)
                        rows=[json.loads(line) for line in raw.splitlines()]
                        whole=validate_rows(rows,name,allow_unread=True)
                        selected=[r for r in rows if r['startMs']>=report.get('windowStartMs',float('inf')) and
                            r['startMs']+r['totalMs']<=report.get('windowEndMs',float('-inf'))]
                        value=validate_rows(selected,name)
                        phases={}
                        for row in selected:
                            for phase in row['phases']:phases.setdefault(phase['phase'],[]).append(phase)
                        value['phases']={phase:dict(samples=len(items),medianMs=statistics.median(x['ms'] for x in items),
                            p95Ms=sorted(x['ms'] for x in items)[math.ceil(len(items)*.95)-1],maxMs=max(x['ms'] for x in items),
                            userTicks=sum(x['userTicks'] for x in items),systemTicks=sum(x['systemTicks'] for x in items)) for phase,items in phases.items()}
                        value['allRows']=whole;value['startupAndCrossingRows']=len(rows)-len(selected)
                        value['sha256']=fingerprint(out/(name+'.jsonl'));report['profiles'][name]=value
                    raw=vm.read('profile-log-pass','cat '+vm.remote+'/pass.jsonl');(out/'pass.jsonl').write_bytes(raw)
                    rows=[json.loads(line) for line in raw.splitlines()]
                    if not rows or any(r.get('kind')!='pass' or not isinstance(r.get('timings'),dict) or
                        type(r.get('totalMs')) not in [int,float] or not math.isfinite(r['totalMs']) or r['totalMs']<0 for r in rows):
                        raise ValueError('full pass timing log unread')
                    selected=[r for r in rows if r['startMs']>=report.get('windowStartMs',float('inf')) and
                        r['startMs']+r['totalMs']<=report.get('windowEndMs',float('-inf'))]
                    if not selected:raise ValueError('no completed full pass inside diagnostic window')
                    report['profiles']['pass']=dict(samples=len(selected),allRows=len(rows),budgetMs=3000,
                        maxMs=max(r['totalMs'] for r in selected),overBudget=[r for r in selected if r['totalMs']>3000],
                        sha256=fingerprint(out/'pass.jsonl'))


if __name__=='__main__':raise SystemExit(main())
