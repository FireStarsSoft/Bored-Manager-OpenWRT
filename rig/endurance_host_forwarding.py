"""Optional per-activity host rules beneath the existing endurance lease.

The original bridge operation owns every read/write and its exact inverse.
This module never acquires a lease, starts a supervisor or changes host policy.
"""
import copy
import datetime as dt
import json
import math
import os
import pathlib
import re
import runpy
import secrets
import sys
import time

import decision_session

from host_underlay import read_file, decode, save_report
from rig_cases import RIG, plan_case
from rig_runner import run_case, source_hashes, verify_target_lock, execute
from topology_phase_budget import active_phase, command_timeout

CORE = runpy.run_path(str(RIG/'host-bridge-firewall.py'))
PROCESS_SCOPE = runpy.run_path(str(RIG/'backend-window.py'))['measurement_process_scope']
BRIDGES = ('bmr-s5l1', 'bmr-s5l2', 'bmr-s5l3', 'bmr-lan')
WINDOW_SECONDS = 2365
PHASE_RESERVE = 185
CHILD_CLEANUP_RESERVE = 10
FINAL_PUBLICATION_RESERVE = 5
KINDS = ('forwarding', 'dhcp-renew')


def need(value, message):
    if not value: raise ValueError('endurance host forwarding: '+message)


def firewall_closed(value):
    """The original bridge wrapper's source/provider/owned-command closure."""
    closure=value.get('ownedChildClosure',{})
    need(value.get('sourceUnchanged') is True and value.get('executableProvidersUnchanged') is True
        and closure.get('stopped') is True and 'pendingChildPid' in closure and closure['pendingChildPid'] is None
        and type(value.get('finishedAt')) is str and value['finishedAt']
        and type(value.get('commands')) is list and value['commands'], 'original firewall source/provider/child closure')
    for command in value['commands']:
        need(type(command) is dict and type(command.get('finishedAtNs')) is int and command['finishedAtNs']>0
            and type(command.get('exit')) is int and command.get('timedOut') is False
            and command.get('outputLimit') is False, 'original firewall command closure')


def pinned(descriptor, maximum):
    need(type(descriptor) is dict and set(descriptor)=={'path','bytes','sha256'}, 'exact file descriptor')
    need(type(descriptor['path']) is str and pathlib.Path(descriptor['path']).is_absolute()
        and type(descriptor['bytes']) is int and 0<descriptor['bytes']<=maximum
        and type(descriptor['sha256']) is str and re.fullmatch('[a-f0-9]{64}',descriptor['sha256']), 'typed bounded pin')
    body,pin=read_file(descriptor['path'],maximum)
    need(pin['bytes']==descriptor['bytes'] and pin['sha256']==descriptor['sha256'], 'input pin differs')
    return decode(body),pin


def load_request(path, sha256, profile, mode):
    """File-only request admission; no host observation or mutation."""
    need(mode=='normal-operation', 'explicit normal-operation required')
    need(type(path) is str and pathlib.Path(path).is_absolute() and
        type(sha256) is str and re.fullmatch('[a-f0-9]{64}',sha256), 'request path and SHA pair')
    body,pin=read_file(path,2<<20);need(pin['sha256']==sha256,'request checksum')
    request=decode(body)
    fields={'schema','executionHold','operationMode','target','profileSha256','bridges','maxWindowSeconds',
        'forwardingProof','protectedObservation','authority','sourceHashes','providers','python'}
    need(type(request) is dict and set(request)==fields and type(request['schema']) is int
        and request['schema']==1 and type(request['executionHold']) is bool, 'exact request schema')
    need(request['operationMode']==mode and request['target']=={'name':'bm-scale-s500','host':'127.0.0.1','port':2222}
        and profile.get('role')=='scale' and profile.get('name')=='bm-scale-s500'
        and profile.get('host')=='127.0.0.1' and type(profile.get('port')) is int and profile['port']==2222,
        'exact isolated scale target')
    need(request['bridges']==list(BRIDGES) and type(request['maxWindowSeconds']) is int
        and request['maxWindowSeconds']==WINDOW_SECONDS, 'four fixed bridges and finite window')
    profile_body,profile_pin=read_file(profile['profilePath'],16384)
    need(profile_pin['sha256']==request['profileSha256'],'profile pin')
    observation,observation_pin=pinned(request['protectedObservation'],32<<20)
    forwarding,forwarding_pin=pinned(request['forwardingProof'],8<<20)
    authority,authority_pin=pinned(request['authority'],65536)
    need(type(authority) is dict and set(authority)=={'schema','sharedHostApproved','operationMode','bridges',
        'maxWindowSeconds','profileSha256','protectedObservationSha256','forwardingProofSha256'}
        and type(authority['schema']) is int and authority['schema']==1 and authority['sharedHostApproved'] is True
        and authority['operationMode']==mode and authority['bridges']==list(BRIDGES)
        and type(authority['maxWindowSeconds']) is int and authority['maxWindowSeconds']==WINDOW_SECONDS
        and authority['profileSha256']==profile_pin['sha256']
        and authority['protectedObservationSha256']==observation_pin['sha256']
        and authority['forwardingProofSha256']==forwarding_pin['sha256'], 'pinned finite shared-host authority')
    need(observation.get('phase')=='observe' and observation.get('complete') is True
        and observation.get('sourceUnchanged') is True and observation.get('applied') is False
        and observation.get('active') is False and observation.get('needsTemporaryRules') is True
        and observation.get('protectedFirewallUnchanged') is True
        and observation.get('protectedNativeFirewallUnchanged') is True
        and observation.get('ownedChildClosure',{}).get('stopped') is True, 'closed protected observation')
    firewall_closed(observation)
    baseline=observation['before'];after=observation['after']
    CORE['same_context'](after,baseline)
    need(after['filter']==baseline['filter'] and after['nft']==baseline['nft'], 'entire protected baseline')
    sources=request['sourceHashes']
    need(type(sources) is dict and 1<=len(sources)<=2048 and all(type(n) is str
        and re.fullmatch('[A-Za-z0-9_.-]+',n) and type(s) is str and re.fullmatch('[a-f0-9]{64}',s)
        for n,s in sources.items()), 'complete frozen rig source pins')
    need(type(request['providers']) is dict and set(request['providers'])=={'ip','iptables','iptables-save','nft'},
        'exact original host executable provider graph')
    python,python_pin=pinned_provider(request['python'])
    need(pathlib.Path(python_pin['path'])==pathlib.Path(sys.executable).resolve(strict=True),
        'provider must be actual controller/child Python executable')
    return dict(request=request,pin=pin,profilePin=profile_pin,forwarding=forwarding,forwardingPin=forwarding_pin,
        observation=observation,observationPin=observation_pin,authorityPin=authority_pin,pythonPin=python_pin)


def pinned_provider(descriptor):
    # Executable bytes are not JSON. Read with the same bounded physical reader.
    need(type(descriptor) is dict and set(descriptor)=={'path','bytes','sha256'},'exact Python provider descriptor')
    need(type(descriptor['path']) is str and pathlib.Path(descriptor['path']).is_absolute()
        and type(descriptor['bytes']) is int and 0<descriptor['bytes']<=64<<20
        and type(descriptor['sha256']) is str and re.fullmatch('[a-f0-9]{64}',descriptor['sha256']), 'typed Python provider')
    body,pin=read_file(descriptor['path'],64<<20)
    need(pin['bytes']==descriptor['bytes'] and pin['sha256']==descriptor['sha256'],'Python provider pin')
    return body,pin


class ForwardingContext:
    def __init__(self, inputs, profile, lease, directory):
        self.inputs,self.profile,self.lease=inputs,profile,lease
        self.request=inputs['request'];need(self.request['executionHold'] is False,'runtime request HOLD')
        CORE['scale_profile'](profile);verify_target_lock(profile,lease)
        self.out=pathlib.Path(directory);self.out.mkdir(mode=0o700,parents=True,exist_ok=False)
        self.deadline=time.monotonic()+WINDOW_SECONDS
        self.comment='bm-rig-bridge-'+secrets.token_hex(16)
        self.baseline=copy.deepcopy(inputs['observation']['before'])
        self.row=dict(schema=1,complete=False,restored=False,active=False,comment=self.comment,
            request=inputs['pin'],phases={},child=dict(started=False,closed=True),
            startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),maxWindowSeconds=WINDOW_SECONDS,
            deathCleanupGuaranteed=False,manualFallbackRequired=False)
        self.save()

    def save(self): save_report(self.out/'result.json',self.row)

    def verify_inputs(self):
        verify_target_lock(self.profile,self.lease)
        need(source_hashes()==self.request['sourceHashes'],'frozen source drift')
        for key in ('pin','profilePin','forwardingPin','observationPin','authorityPin','pythonPin') + (('freshWirePin',) if 'freshWirePin' in self.inputs else ()):
            wanted=self.inputs[key]
            need(read_file(wanted['path'],64<<20)[1]==wanted,'input/provider native drift: '+key)

    def phase(self, name, reserve_after):
        seconds=min(180,self.deadline-time.monotonic()-reserve_after-5-FINAL_PUBLICATION_RESERVE)
        need(seconds>0,'insufficient shared window budget before '+name)
        # Includes source/provider checks and final publication, not only reads.
        try:
            with PROCESS_SCOPE(seconds,self.profile['role'],cleanup_seconds=5):
                return self._phase(name,reserve_after)
        except (Exception,KeyboardInterrupt) as error:
            if name in self.row['phases']:
                self.row['phases'][name].update(complete=False,scopeError=type(error).__name__+': '+str(error))
            raise

    def _phase(self, name, reserve_after):
        self.verify_inputs()
        need(time.monotonic()+reserve_after+5+FINAL_PUBLICATION_RESERVE<self.deadline,'remaining phase and cleanup reserve')
        out=self.out/name;out.mkdir(mode=0o700)
        report=dict(schema=1,phase=name,complete=False,active=False,restored=False,applied=False,journal=[],
            comment=self.comment,forwardingProof=self.inputs['forwardingPin'])
        if name=='enable':self.enable=report
        self.row['phases'][name]=dict(path=str(out/'result.json'),complete=False);self.save()
        op=None
        try:
            op=CORE['Operation'](self.profile,out,report,self.inputs['forwarding'],self.inputs['forwardingPin'],self.lease)
            op.reader.deadline=min(op.reader.deadline,self.deadline-reserve_after-5-FINAL_PUBLICATION_RESERVE)
            need(op.sources==self.request['sourceHashes'],'phase frozen source')
            CORE['validate_forwarding'](self.inputs['forwarding'],self.profile,op.host)
            for tool in self.request['providers']:op.reader.tool(tool)
            need(op.reader.tools==self.request['providers'],'current executable provider graph')
            def guest_identity(label):
                remaining=op.reader.deadline-time.monotonic()
                need(math.isfinite(remaining) and remaining>0,'original host phase deadline before guest read')
                return op.vm.run(label,'/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id',timeout=min(25,remaining)).stdout.decode().splitlines()
            boot=guest_identity('endurance-host-guest-identity')
            need(boot==['bm-scale-s500',self.inputs['forwarding']['guestBootId']],'current guest identity/boot')
            before=op.snapshot();report['before']=before
            CORE['same_context'](before,self.baseline)
            original_protected=(CORE['protected'](before['filter'],self.comment)==self.baseline['filter'] and
                CORE['nft_protected'](before['nft'],before['filter'],self.comment)==self.baseline['nft'])
            if name!='restore':need(original_protected,'current protected native graph')
            if name=='observe':
                need(not CORE['own_rows'](before['filter'],self.comment),'fresh nonce absent')
            elif name=='enable':
                need(not CORE['own_rows'](before['filter'],self.comment),'fresh enable nonce absent')
                op.require_budget(9,4,[self.observe['before']['readLengths'],self.observe['after']['readLengths']])
                for bridge in BRIDGES:op.write('insert',bridge,self.comment,before)
                report.update(applied=True,active=True)
            else:
                op.require_budget(9,4)
                CORE['restore_attempt'](op,self.enable,before,self.comment)
                report.update(restored=True)
            after=op.snapshot();report['after']=after;CORE['same_context'](after,self.baseline)
            own=CORE['own_rows'](after['filter'],self.comment)
            need(len(own)==(4 if name=='enable' else 0),'exact phase owned rule set')
            need(CORE['protected'](after['filter'],self.comment)==CORE['protected'](before['filter'],self.comment) and
                CORE['nft_protected'](after['nft'],after['filter'],self.comment)==CORE['nft_protected'](before['nft'],before['filter'],self.comment),
                'exact inverse preserves every observed foreign rule')
            if name=='observe':need(after['filter']==self.baseline['filter'] and after['nft']==self.baseline['nft'],'full observed baseline')
            need(guest_identity('endurance-host-guest-closing')==boot,'guest closing identity')
            report.update(complete=True,protectedFirewallUnchanged=original_protected,protectedNativeFirewallUnchanged=original_protected)
        except (Exception,KeyboardInterrupt) as error:
            report.update(complete=False,error=type(error).__name__+': '+str(error))
        finally:
            if op is not None:
                report['commands']=op.reader.records;report['executables']=op.reader.tools
                report['ownedChildClosure']=op.reader.close()
                try:
                    for tool in tuple(op.reader.tools):op.reader.tool(tool)
                    need(op.reader.tools==self.request['providers'],'executable closing graph')
                    report['executableProvidersUnchanged']=True
                except TimeoutError:raise
                except Exception as error:report.update(executableProvidersUnchanged=False,providerError=str(error))
                try:report['sourceUnchanged']=source_hashes()==op.sources
                except TimeoutError:raise
                except Exception as error:report.update(sourceUnchanged=False,sourceClosingError=str(error))
                report['complete']=report['complete'] and report['executableProvidersUnchanged'] and report['sourceUnchanged'] and report['ownedChildClosure']['stopped']
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat()
            if report['complete']:
                try:firewall_closed(report)
                except ValueError as error:report.update(complete=False,closureError=str(error))
            save_report(out/'result.json',report)
            self.row['phases'][name].update(complete=report['complete'],pin=read_file(out/'result.json',32<<20)[1]);self.save()
            if name=='enable':self.enable=report
        need(report['complete'],'incomplete '+name+' phase; retain exact journal')
        self.verify_inputs()
        return report

    def run(self, plan, directory, options):
        need(plan.get('case') in KINDS and type(plan.get('timeoutSeconds')) is int and
            0<plan['timeoutSeconds']<=1800,'original finite forwarding/DHCP case')
        need(plan==plan_case(plan['case'],self.profile,options,pathlib.Path(directory)/'raw.json'),
            'exact existing frozen business child plan; no host-rule mutator')
        need(pathlib.Path(plan['argv'][0]).resolve(strict=True)==pathlib.Path(self.inputs['pythonPin']['path']),
            'actual business Python matches pinned provider')
        result=None;self.enable=None
        try:
            self.observe=self.phase('observe',PHASE_RESERVE+plan['timeoutSeconds']+CHILD_CLEANUP_RESERVE+PHASE_RESERVE)
            self.phase('enable',plan['timeoutSeconds']+CHILD_CLEANUP_RESERVE+PHASE_RESERVE)
            business_seconds=min(plan['timeoutSeconds']+7,self.deadline-time.monotonic()-PHASE_RESERVE-3-FINAL_PUBLICATION_RESERVE)
            need(business_seconds>7,'child plus exact inverse reserve')
            business_deadline=time.monotonic()+business_seconds
            child=self.row['child']
            def owned_execute(argv,stdout,stderr,timeout,mode,role,cwd=None):
                need(cwd is None,'original business working directory')
                record={};child['command']=record
                previous={key:os.environ.get(key) for key in ('RIG_TARGET','RIG_MODE','PYTHONDONTWRITEBYTECODE')}
                primary=None
                try:
                    os.environ.update(RIG_TARGET='vm',RIG_MODE=mode,PYTHONDONTWRITEBYTECODE='1')
                    left=min(timeout,business_deadline-time.monotonic()-7)
                    need(left>0,'bounded business command and publication reserve')
                    child.update(started=True,closed=False);self.save()
                    decision_session.bounded_command(argv,timeout=left,stdout_cap=32<<20,stderr_cap=1<<20,
                        record=record,on_record=lambda unused:self.save(),out_dir=pathlib.Path(stdout).parent,label='business')
                except (Exception,KeyboardInterrupt) as error:primary=error
                finally:
                    for key,value in previous.items():
                        if value is None:os.environ.pop(key,None)
                        else:os.environ[key]=value
                    child['closed']=record.get('cleanup',{}).get('stopped') is True
                    child['exit']=record.get('exit')
                    if not isinstance(primary,TimeoutError):self.save()
                if isinstance(primary,TimeoutError):raise primary
                for name,target,cap in (('stdout',stdout,32<<20),('stderr',stderr,1<<20)):
                    artifact=record.get(name)
                    need(type(artifact) is dict and artifact.get('truncated') is False,'full retained business '+name)
                    body,pin=read_file(artifact['path'],cap)
                    need(pin['sha256']==artifact['sha256'] and pin['bytes']==artifact['bytes'],'retained business raw pin')
                    with pathlib.Path(target).open('xb') as stream:stream.write(body)
                ordinary=(record.get('state')=='finished' and child['closed'] and type(record.get('exit')) is int
                    and record['exit'] in (0,1) and not record.get('artifactError'))
                if primary is not None and not (ordinary and isinstance(primary,ValueError) and record['exit']==1):raise primary
                need(ordinary,'business closure/exit unknown')
                return record['exit']
            with PROCESS_SCOPE(business_seconds,self.profile['role'],cleanup_seconds=3):
                self.row['active']=True;self.save()
                result=run_case(plan,self.profile,directory,options,executor=owned_execute,lock_descriptor=self.lease)
            need(child['closed'] is True,'owned child closure unknown')
            need(result.get('finishedAt') and type(result.get('exitCode')) is int and result['exitCode'] in (0,1)
                and all(result.get(k) is True for k in ('sourceUnchanged','profileUnchanged','inputsUnchanged'))
                and not result.get('error'),'case source/input/remote closure unknown')
            self.row['caseComplete']=result['complete']
        except (Exception,KeyboardInterrupt) as error:
            self.row['error']=type(error).__name__+': '+str(error)
        finally:
            if self.enable is not None and self.enable.get('journal'):
                self.row['active']=None
                safe=False
                try:firewall_closed(self.enable);safe=True
                except ValueError as error:self.row['hostClosureError']=str(error)
                if safe:
                    try:
                        restored=self.phase('restore',0);self.row.update(restored=True,active=False,ownedRulesRestored=True)
                        self.row['protectedBaselineUnchanged']=restored['protectedFirewallUnchanged'] and restored['protectedNativeFirewallUnchanged']
                        if not self.row['protectedBaselineUnchanged']:
                            self.row['restoreError']='foreign protected firewall drift; exact owned rules removed and foreign state preserved'
                    except (Exception,KeyboardInterrupt) as error:self.row['restoreError']=type(error).__name__+': '+str(error)
                if self.row['restored'] is not True:self.row['manualFallbackRequired']=True
            else:self.row.update(restored=True,active=False,noWriteAttempted=True)
            self.row['businessCleanupPending']=self.row['child']['closed'] is not True
            eligible=(self.row.get('caseComplete') is True and self.row['restored'] is True
                and not self.row.get('error') and not self.row.get('restoreError'))
            # The body cannot certify its own final write. The in-process
            # endurance activity receives the endcap only AFTER this scope and
            # readback close; its ordinary parent report persists that result.
            self.row.update(complete=False,bodyComplete=eligible,outerEndcapPending=True)
            self.row['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat()
            left=self.deadline-time.monotonic()
            if left>1:
                try:
                    with PROCESS_SCOPE(min(4,left-1),self.profile['role'],cleanup_seconds=1):
                        self.save()
                        _,publication=read_file(self.out/'result.json',32<<20)
                    self.row['elapsedSeconds']=WINDOW_SECONDS-(self.deadline-time.monotonic())
                    need(self.row['elapsedSeconds']<=WINDOW_SECONDS,'final publication/endcap exceeded shared window')
                    self.row.update(complete=eligible,outerEndcapPending=False,publication=publication,
                        operationClosedWithinWindow=True)
                except (Exception,KeyboardInterrupt) as error:
                    self.row.update(complete=False,operationClosedWithinWindow=False,
                        publicationError=type(error).__name__+': '+str(error))
            else:
                self.row.update(complete=False,operationClosedWithinWindow=False,
                    publicationError='shared deadline exhausted; no total/cap closure claim')
        need(self.row['complete'],'activity or exact restore incomplete; stop endurance before next window')
        return result


def fresh_reference_inputs(profile, wire, lease, directory, *, shared_host_approved=False):
    """Build current original-oracle inputs under its existing parent lease.

    The explicit topology permission authorizes only the existing four scoped
    rules. Every invocation obtains NEW traffic-free fixture/observation pins;
    no initial request, old boot or old wire can be adopted for the outro.
    """
    need(shared_host_approved is True, 'explicit original-reference shared-host approval')
    verify_target_lock(profile, lease)
    directory = pathlib.Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = source_hashes()
    wire_body, wire_pin = read_file(wire, 8<<20)
    options = dict(lan=1000, wan=500, wire_clients=str(wire), maintenance=True,
                   prepare_only=True, existing_clients_only=True)
    prepared = directory/'fixture-preparation'
    plan = plan_case('forwarding', profile, options, prepared/'raw.json')
    def bounded_prepare(argv, stdout, stderr, timeout, mode, role, cwd=None):
        return execute(argv,stdout,stderr,command_timeout(timeout),mode,role,cwd=cwd)
    result = run_case(plan, profile, prepared, options, executor=bounded_prepare, lock_descriptor=lease)
    need(result.get('complete') is True and all(result.get(k) is True for k in
         ('sourceUnchanged', 'profileUnchanged', 'inputsUnchanged')) and not result.get('error'),
         'fresh read-only existing1000 preparation/closing')
    forwarding_path = prepared/'raw.json'
    forwarding_body, forwarding_pin = read_file(forwarding_path, 8<<20)
    forwarding = decode(forwarding_body)
    observation_dir = directory/'protected-observation'
    observation_dir.mkdir(mode=0o700)
    report = dict(schema=1, phase='observe', complete=False, active=False,
                  restored=False, applied=False, journal=[], forwardingProof=forwarding_pin,
                  startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
    operation = None
    try:
        operation = CORE['Operation'](profile, observation_dir, report, forwarding, forwarding_pin, lease)
        CORE['validate_forwarding'](forwarding, profile, operation.host)
        boot = operation.vm.read('reference-host-opening-boot', '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id').decode().splitlines()
        need(boot == ['bm-scale-s500', forwarding['guestBootId']], 'fresh reference proof current boot')
        before = operation.snapshot(); report['before'] = before
        comment = 'bm-rig-bridge-'+secrets.token_hex(16); report['comment'] = comment
        need(not CORE['own_rows'](before['filter'], comment), 'fresh observation nonce absent')
        CORE['nft_own_rows'](before['nft'], before['filter'], comment)
        effective = all(before['bridgeNetfilter']['bridgeNF']=='1' or before['bridgeNetfilter'][b]=='1' for b in BRIDGES)
        report.update(requiresApproval=True, requiresBlockedPathReview=True,
                      needsTemporaryRules=before['filterSummary']['policies']['FORWARD']=='DROP' and effective)
        after = operation.snapshot(); report['after'] = after
        CORE['same_context'](after, before)
        need(after['filter']==before['filter'] and after['nft']==before['nft'], 'complete protected observation unchanged')
        need(operation.vm.read('reference-host-closing-boot', '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id').decode().splitlines()==boot,
             'reference observation closing boot')
        report.update(complete=True, protectedFirewallUnchanged=True, protectedNativeFirewallUnchanged=True)
    except BaseException as error:
        report.update(complete=False, error=type(error).__name__+': '+str(error))
        raise
    finally:
        if operation is not None:
            report['commands'] = operation.reader.records
            report['ownedChildClosure'] = operation.reader.close()
            try:
                for name in ('ip', 'iptables', 'iptables-save', 'nft'): operation.reader.tool(name)
                report['executables'] = operation.reader.tools
                report['executableProvidersUnchanged'] = True
                report['sourceUnchanged'] = source_hashes()==source==operation.sources
                report['complete'] = report['complete'] and report['sourceUnchanged'] and report['ownedChildClosure'].get('stopped') is True
            except BaseException as error:
                report.update(complete=False, closingError=type(error).__name__+': '+str(error))
        report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        save_report(observation_dir/'result.json', report)
    firewall_closed(report)
    need(report['complete'] is True, 'fresh protected observation complete')
    need(report['needsTemporaryRules'] is True, 'reference path does not match declared temporary-rule authority')
    observation_pin = read_file(observation_dir/'result.json', 32<<20)[1]
    descriptor = lambda pin: {k:pin[k] for k in ('path', 'bytes', 'sha256')}
    profile_pin = read_file(profile['profilePath'], 16384)[1]
    authority = dict(schema=1, sharedHostApproved=True, operationMode='normal-operation', bridges=list(BRIDGES),
                     maxWindowSeconds=WINDOW_SECONDS, profileSha256=profile_pin['sha256'],
                     protectedObservationSha256=observation_pin['sha256'], forwardingProofSha256=forwarding_pin['sha256'])
    save_report(directory/'authority.json', authority)
    python_pin = read_file(pathlib.Path(sys.executable).resolve(strict=True), 64<<20)[1]
    request = dict(schema=1, executionHold=False, operationMode='normal-operation',
                   target=dict(name='bm-scale-s500', host='127.0.0.1', port=2222),
                   profileSha256=profile_pin['sha256'], bridges=list(BRIDGES), maxWindowSeconds=WINDOW_SECONDS,
                   forwardingProof=descriptor(forwarding_pin), protectedObservation=descriptor(observation_pin),
                   authority=descriptor(read_file(directory/'authority.json',65536)[1]),
                   sourceHashes=source, providers=report['executables'], python=descriptor(python_pin))
    save_report(directory/'request.json', request)
    request_pin = read_file(directory/'request.json',2<<20)[1]
    need(read_file(wire,8<<20)==(wire_body,wire_pin) and source_hashes()==source, 'fresh reference wire/source closing')
    loaded = load_request(request_pin['path'], request_pin['sha256'], profile, 'normal-operation')
    loaded['freshWirePin'] = wire_pin
    return loaded
