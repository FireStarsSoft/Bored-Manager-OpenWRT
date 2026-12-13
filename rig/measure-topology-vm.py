#!/usr/bin/env python3
"""Measure a prepared multi-LAN workload with the shared read-only collector."""
import argparse
import contextlib
import json
import pathlib
import runpy
import re
import time
from types import SimpleNamespace

from lab_session import LabSession, digest, collector_checkpoint
from latency_summary import summarize
from load_topology import load_plan
from measurement_context import host_context, validate_context
from measurement_quality import quality_problems
from peer_state import read_peer_state
from resource_limits import validate_limits
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, source_hashes, target_lock, verify_target_lock
from scale_state import SNAPSHOTS
from topology_state import TopologyState

GATES=runpy.run_path(str(RIG/'measure-vm.py'))['problems']
MEASUREMENT_SCOPE=runpy.run_path(str(RIG/'backend-window.py'))['measurement_process_scope']


class MeasurementPhases:
    """Sequential existing timers;180s is a refusal policy, not an SSH-max sum."""
    def __init__(self,samples,interval):
        if type(samples) is not int or not 20<=samples<=120 or type(interval) is not int or not 1<=interval<=60:
            raise ValueError('bounded topology measurement phase request')
        self.samples,self.interval=samples,interval
        self.plan=dict(beforeSeconds=180,collectorSeconds=samples*(interval+3)+60,
                       afterSeconds=180,failureEvidenceSeconds=120)
        self.report=dict(plan=self.plan,phases=[],complete=False,failed=False,
            policy='sequential bounded phases; slow bookends refuse; not a full topology lifecycle bound')
        self.context=None;self.current=None;self.failure_deadline=None

    def _enter(self,label,seconds):
        began=time.monotonic()
        self.context=MEASUREMENT_SCOPE(seconds,'scale')
        self.context.__enter__()
        self.current=dict(label=label,seconds=seconds,beganMonotonic=began,complete=False)
        self.current['deadlineMonotonic']=self.current['beganMonotonic']+seconds
        self.report['phases'].append(self.current)

    def _leave(self,error=None):
        context,self.context=self.context,None
        if context is None:return
        try:
            context.__exit__(type(error) if error is not None else None,error,error.__traceback__ if error is not None else None)
            self.current['complete']=error is None
        finally:self.current['finishedMonotonic']=time.monotonic()

    def check(self):
        if self.context is None or time.monotonic()>=self.current['deadlineMonotonic']:
            raise TimeoutError('topology measurement '+str(self.current and self.current['label'])+' phase deadline')

    def next(self,label):
        expected={'before':'collector','collector':'after'}
        if self.report['failed'] or expected.get(self.current['label'])!=label:
            raise ValueError('topology measurement phase order or prior failure')
        self.check();self._leave();self._enter(label,self.plan[label+'Seconds'])

    def fail(self,error):
        if self.report['failed']:
            self.check();return  # Never reset a previous failure-evidence deadline.
        now=time.monotonic();self.report.update(failed=True,error=type(error).__name__+': '+str(error))
        self.current['error']=self.report['error']
        # A phase alarm already reserved120s from its original expiry. Preserve
        # that absolute bound rather than refreshing it when the writer catches it.
        self.failure_deadline=min(now,self.current['deadlineMonotonic'])+120
        self._leave(error)
        left=self.failure_deadline-time.monotonic()
        if left<=0:raise TimeoutError('topology measurement failure evidence deadline')
        self._enter('failure-evidence',left)
        self.current['deadlineMonotonic']=self.failure_deadline

    def __enter__(self):self._enter('before',180);return self

    def __exit__(self,kind,error,traceback):
        if error is not None:self.report.update(failed=True,error=type(error).__name__+': '+str(error))
        try:
            self.check()
            self._leave(error)
            self.report['complete']=error is None and not self.report['failed'] and self.current['label']=='after'
        except BaseException as closing:
            self.report.update(complete=False,failed=True,closingError=type(closing).__name__+': '+str(closing))
            self._leave(closing)
            if error is None:raise
            error.add_note(self.report['closingError'])
        return False


def setup_reference(path, pin, boot=None):
    """Reference a separate diagnostic; never add its passes to this window."""
    from pass_capture import read_setup_reference
    path=pathlib.Path(path)
    if not re.fullmatch('[a-f0-9]{64}',pin or ''):
        raise ValueError('bounded pinned setup summary required')
    value=read_setup_reference(path,pin)
    request=value.get('request',{});guest=value.get('guest',{})
    if (value.get('complete') is not True or value.get('mode')!='setup'
            or value.get('diagnosticOnly') is not True or value.get('calibrated') is not False
            or value.get('acceptance') is not False or value.get('performanceAccepted') is not False
            or value.get('enduranceAccepted') is not False or request.get('mode')!='setup'
            or value.get('inputsUnchanged') is not True or value.get('toolHashes')!=source_hashes()
            or value.get('observerSourceSha256')!=fingerprint(RIG/'pass-observer.uc')
            or request.get('seconds')!=120 or guest.get('collectionComplete') is not True
            or guest.get('initialLifetimeLeftCensored') is not True or guest.get('mode')!='setup'
            or (boot is not None and request.get('boot')!=boot)):
        raise ValueError('setup summary incomplete, foreign or qualification scope changed')
    return dict(path=str(path.resolve()),sha256=pin,diagnosticOnly=True,calibrated=False,
        minimumPassesContribution=0,initialLifetime=guest.get('initialLifetime'),
        initialLifetimeLeftCensored=True,observedWindow=guest.get('observedWindow'),recordingBounds=guest.get('recordingBounds'))


def collect_topology(vm, command, source, timeout, result, peer_check, *, phases=None):
    """Spool complete raw bytes before the current owner guard, then decode.

    Decoded graph headroom is a separate qualification under the same host AS
    budget. This file-backed seam does not claim streaming JSON or VM success.
    """
    result['collectorPhase']='capture'
    if phases is not None:phases.next('collector')
    got=vm.run_spooled('measure',command,source,timeout=timeout,expected=None)
    if phases is not None:
        phases.next('after')
        # Only a complete, owned-child-closed capture returned by run_spooled may
        # hand its unchanged pinned bytes to the independent AFTER consumer bound.
        result['collectorConsumerBudget']=dict(transportDeadlineMonotonic=got.deadline,
            deadlineMonotonic=phases.current['deadlineMonotonic'],scope='completed pinned capture AFTER verification/decode')
        got.deadline=phases.current['deadlineMonotonic']
    result['collectorCapture']=dict(stdout=got.stdout,stderr=got.stderr,exit=got.returncode,
        transportComplete=True,sourceSha256=digest(source))
    result['collectorPhase']='measured-peer-guard'
    collector_checkpoint(result,'measured-guard-before')
    got.verify();peer_check('measured')
    collector_checkpoint(result,'measured-guard-after')
    if got.returncode or got.stderr['bytes']:
        raise ValueError('collector exited or emitted a diagnostic; inspect raw evidence')
    result['collectorPhase']='parse'
    collector_checkpoint(result,'decode-before')
    result.update(got.load_json());result['measurementSourceSha256']=digest(source)
    collector_checkpoint(result,'decode-after')
    result['collectorPhase']='merged'


def _main(argv=None, *, lock_descriptor=None, owned_boot=None, original_reference=None, original_owner=None, phases=None):
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['profile','topology','wire-directory','out']:p.add_argument('--'+n,required=True)
    p.add_argument('--samples',type=int,default=110);p.add_argument('--interval-seconds',type=int,default=32)
    p.add_argument('--minimum-passes',type=int,default=100)
    p.add_argument('--diagnostic-observer',action='store_true',help='label samples collected with the enclosing diagnostic observer')
    p.add_argument('--setup-diagnostic');p.add_argument('--setup-diagnostic-sha256')
    p.add_argument('--verify-topology-sticky',action='store_true',help='require current per-instance DHCP persistence brackets for multi/mixed')
    p.add_argument('--peer-profile')
    p.add_argument('--peer-profile-sha256')
    args=p.parse_args(argv)
    if phases is not None and (phases.samples,phases.interval)!=(args.samples,args.interval_seconds):
        raise ValueError('topology phase request differs from actual collector argv')
    if bool(args.setup_diagnostic)!=bool(args.setup_diagnostic_sha256) or (args.setup_diagnostic and not args.diagnostic_observer):
        p.error('setup diagnostic needs paired pin and diagnostic-observer')
    if bool(args.peer_profile)!=bool(args.peer_profile_sha256):
        p.error('--peer-profile and --peer-profile-sha256 are required together')
    profile=load_profile(args.profile);plan=load_plan(args.topology)
    setup_pin=setup_reference(args.setup_diagnostic,args.setup_diagnostic_sha256) if args.setup_diagnostic else None
    sticky_required=plan.get('variant') in ('multi','mixed')
    if profile['role']!='scale' or not 20<=args.samples<=120 or not 1<=args.interval_seconds<=60 or not 0<=args.minimum_passes<args.samples:
        p.error('isolated scale target and bounded sample/pass counts required')
    managed_peer=None
    if args.peer_profile:
        from peer_profile import load_managed_profile
        managed_peer=load_managed_profile(args.peer_profile,args.peer_profile_sha256,profile)
    if original_owner is not None:
        from topology_owned_boot import OriginalPeerMeasurementOwner
        if (type(original_owner) is not OriginalPeerMeasurementOwner or owned_boot is not None
                or managed_peer is not None or original_reference is not None or lock_descriptor is None
                or plan.get('variant') not in ('multi','mixed') or original_owner.plan != plan
                or original_owner.vm.profile != profile):
            raise ValueError('original peer measurement needs a distinct same-process qualified owner and lease')
        original_owner.measurement_guard(original_owner.vm,lock_descriptor)
    if owned_boot is not None:
        from topology_owned_boot import TopologyOwnedBoot
        if (type(owned_boot) is not TopologyOwnedBoot or managed_peer is None or lock_descriptor is None
                or owned_boot.plan != plan):
            raise ValueError('owned topology measurement needs a live qualified witness, paired profile and same-process lease')
        # Validate the live object before creating evidence or reading DHCP.
        owned_boot.measurement_guard(SimpleNamespace(profile=profile),managed_peer,lock_descriptor)
    if sticky_required != args.verify_topology_sticky:
        p.error('multi/mixed measurement requires --verify-topology-sticky; other variants retain their existing scope')
    out=pathlib.Path(args.out).resolve();wire=pathlib.Path(args.wire_directory).resolve()
    if out.is_relative_to(RIG.parent):p.error('evidence must stay outside the public repository')
    staged=plan['variant'] in ('single-50','single-250')
    if staged and (owned_boot is None or not isinstance(original_reference,dict)
            or original_reference.get('snapshot',{}).get('boot','').strip()!=owned_boot.initial_boot):
        p.error('staged measurement requires the current same-process owner original reference')
    if not staged and original_reference is not None:
        p.error('original reference keyword is only for owned intermediate stages')
    proofs={lan['name']:json.loads((wire/(lan['name']+'-dhcp.json')).read_text()) for lan in plan['lans'] if lan['dhcpClients']}
    proof_hashes={name:fingerprint(wire/(name+'-dhcp.json')) for name in proofs}
    out.mkdir(mode=0o700,parents=True,exist_ok=False);reads=out/'reads';reads.mkdir(mode=0o700)
    metadata={};vm=LabSession(profile,reads,metadata);reader=TopologyState(vm,plan,proofs,
        **(dict(original=original_reference) if staged else {}))
    wanted={lan['instance']:lan['dhcpClients'] for lan in plan['lans'] if lan['dhcpClients']}
    result=dict(complete=False,calibrated=False,diagnosticOnly=args.diagnostic_observer,expectedBackend='ucode',ssh='127.0.0.1:2222',topology=plan,
        toolHashes=source_hashes(),topologySha256=fingerprint(args.topology),profileSha256=fingerprint(args.profile),wireHashes=proof_hashes,
        minimumPasses=args.minimum_passes,requestedLoad=dict(sessions=plan['expected']['pppoe'],assignments=plan['expected']['dhcp'],
        wan=plan['expected']['wan'],lan=plan['expected']['lan']),hostContext=host_context())
    if phases is not None:result['measurementPhaseBudget']=phases.report
    if setup_pin is not None:result['setupDiagnostic']=setup_pin
    peer_guard=None
    if managed_peer is not None:
        result.update(peerProfile=managed_peer['pin'],peerProfileChecks=[],peerProfileErrors=[])

    if original_owner is not None:
        result.update(originalPeerOwner=original_owner.report(),peerProfileChecks=[],peerProfileErrors=[])

    def peer_check(label):
        if peer_guard is not None:
            try:result['peerProfileChecks'].append(peer_guard.verify(label))
            except (Exception,KeyboardInterrupt) as error:
                result['peerProfileErrors'].append(dict(label=label,error=type(error).__name__+': '+str(error)))
                raise

    def sticky_guard(label):
        verify_target_lock(profile,lock_fd)
        peer_check(label)
        if (result['toolHashes']!=source_hashes() or result['topologySha256']!=fingerprint(args.topology)
                or result['profileSha256']!=fingerprint(args.profile)
                or any(proof_hashes[n]!=fingerprint(wire/(n+'-dhcp.json')) for n in proofs)):
            raise ValueError('topology sticky source or measurement inputs changed')

    if lock_descriptor is None:
        lease=target_lock(profile)
    else:
        verify_target_lock(profile,lock_descriptor)
        lease=contextlib.nullcontext(lock_descriptor)
    with lease as lock_fd:
        try:
            vm.ownership()
            if managed_peer is not None:
                from peer_profile import PeerProfileGuard
                peer_guard=(PeerProfileGuard(vm,managed_peer,lock_fd) if owned_boot is None
                            else owned_boot.measurement_guard(vm,managed_peer,lock_fd))
                peer_check('initial')
            elif original_owner is not None:
                peer_guard=original_owner.measurement_guard(vm,lock_fd);peer_check('initial')
            if sticky_required:reader.enable_sticky(sticky_guard)
            before=reader.read('before');result['guestBootId']=before['boot'];validate_context(result)
            if setup_pin is not None:setup_reference(args.setup_diagnostic,args.setup_diagnostic_sha256,before['boot'])
            stable={k:vm.read('before-'+k,SNAPSHOTS[k]).decode() for k in ['config','packages','firmware','module','luci','native','networkInit']}
            result['beforeStateSha256']=fingerprint(reads/'before-state.json')
            result['peerBefore']=read_peer_state([r['ip'] for r in before['sessions']],vm.root/'work')
            source=(RIG/'measure.uc').read_bytes()
            command=f"BM_RIG_MEASURE_ASSIGNMENTS='' BM_RIG_MEASURE_SAMPLES={args.samples} BM_RIG_MEASURE_INTERVAL={args.interval_seconds} ucode -"
            collect_topology(vm,command,source,args.samples*(args.interval_seconds+3)+60,result,peer_check,phases=phases)
            validate_limits(result.get('kernelLimitsBefore'),plan['expected']['lan'])
            result['problems']=GATES(result,plan['expected']['pppoe'],plan['expected']['dhcp'],'ucode',args.samples,wanted)
            result['problems']+=quality_problems(result,args.minimum_passes)
            after=reader.read('after');result['afterStateSha256']=fingerprint(reads/'after-state.json')
            if before['boot']!=after['boot'] or before['clients']!=after['clients'] or before['kernel']!=after['kernel']:
                result['problems'].append('topology changed during the measurement')
            if sticky_required:
                from topology_sticky import same_phase
                result['topologyStickyPhaseProof']=same_phase(plan,before,after)
            result['peerAfter']=read_peer_state([r['ip'] for r in after['sessions']],vm.root/'work')
            for k,raw in stable.items():
                if vm.read('after-'+k,SNAPSHOTS[k]).decode()!=raw:result['problems'].append('changed '+k)
            result['installedSources']=stable
            result['inputsUnchanged']=(result['toolHashes']==source_hashes() and result['topologySha256']==fingerprint(args.topology)
                and result['profileSha256']==fingerprint(args.profile) and all(proof_hashes[n]==fingerprint(wire/(n+'-dhcp.json')) for n in proofs))
            if setup_pin is not None:setup_reference(args.setup_diagnostic,args.setup_diagnostic_sha256,before['boot'])
            if not result['inputsUnchanged']:result['problems'].append('measurement inputs changed')
            result['complete']=not result['problems']
        except (Exception,KeyboardInterrupt) as error:
            result['error']=f'{type(error).__name__}: {error}';result['complete']=False
            if phases is not None:phases.fail(error)
        finally:
            if phases is not None:phases.check()
            if setup_pin is not None:
                try:setup_reference(args.setup_diagnostic,args.setup_diagnostic_sha256,result.get('guestBootId'))
                except (Exception,KeyboardInterrupt) as error:
                    result['complete']=False;result['setupDiagnosticClosingError']=type(error).__name__+': '+str(error)
                    if phases is not None:phases.fail(error)
            if phases is not None:phases.check()
            if sticky_required:
                result['topologyStickyWitnesses']=reader.sticky_witnesses
                try:reader.check_sticky(('before','after'));result['topologyStickyComplete']=True
                except (Exception,KeyboardInterrupt) as error:
                    result.setdefault('error',type(error).__name__+': '+str(error));result['complete']=False
                    result['topologyStickyComplete']=False
                    result.setdefault('topologyStickyCleanupErrors',[]).append(type(error).__name__+': '+str(error))
                    if phases is not None:phases.fail(error)
            if phases is not None:phases.check()
            if peer_guard is not None:
                try:
                    collector_checkpoint(result,'final-guard-before')
                    peer_check('final')
                    collector_checkpoint(result,'final-guard-after')
                    if (result['toolHashes']!=source_hashes() or result['topologySha256']!=fingerprint(args.topology)
                            or result['profileSha256']!=fingerprint(args.profile)
                            or any(proof_hashes[n]!=fingerprint(wire/(n+'-dhcp.json')) for n in proofs)):
                        result['inputsUnchanged']=False
                        raise ValueError('managed topology measurement source or inputs changed')
                except (Exception,KeyboardInterrupt) as error:
                    result.setdefault('error',type(error).__name__+': '+str(error));result['complete']=False
                    result.setdefault('peerProfileCleanupErrors',[]).append(type(error).__name__+': '+str(error))
                    if phases is not None:phases.fail(error)
                if result['peerProfileErrors']:result['complete']=False
            collector_checkpoint(result,'raw-save-before')
            if phases is not None:phases.check()
            if phases is not None:
                result['measurementPhaseBudget']=dict(phases.report,
                    scope='at-publication/incomplete; enclosing topology-window parent final phase closure authoritative',
                    serializedAtPublication=True,parentFinalClosureAuthoritative=True)
            save_json(out/'raw.json',result)
            collector_checkpoint(result,'raw-save-after')
            summary=summarize(result)
            if phases is not None:summary['measurementPhaseBudget']=result['measurementPhaseBudget']
            if phases is not None:phases.check()
            save_json(out/'summary.json',summary)
            if phases is not None:phases.check()
            collector_checkpoint(result,'summary-save-after')
            if phases is not None:phases.check()
            save_json(out/'collector-host-memory.json',dict(scope='host phase observations only; no guest acceptance',
                phases=result.get('collectorHostMemory',[]),rawCapture=metadata.get('runs',[])[-1].get('collectorHostMemory')
                if metadata.get('runs',[]) and metadata['runs'][-1].get('spooled') else None))
    if phases is not None:phases.check()
    print(json.dumps(dict(complete=result['complete'],passed=summary['passed'],error=result.get('error'),problems=summary['problems'])))
    return 0 if result['complete'] and summary['passed'] else 1


def main(argv=None, *, lock_descriptor=None, owned_boot=None, original_reference=None, original_owner=None, phase_budget=None):
    keywords=dict(lock_descriptor=lock_descriptor,owned_boot=owned_boot,original_reference=original_reference,original_owner=original_owner)
    if phase_budget is None:return _main(argv,**keywords)
    if (type(phase_budget) is not tuple or len(phase_budget)!=4 or not callable(phase_budget[2])
            or type(phase_budget[3]) is not dict or lock_descriptor is None
            or (owned_boot is None)==(original_owner is None)):
        raise ValueError('topology measurement phases require same-process owner/check/report/lease')
    samples,interval,check,parent=phase_budget
    with MeasurementPhases(samples,interval) as phases:
        parent['measurementPhaseBudget']=phases.report
        check('measurement-before',qualified=True)
        code=_main(argv,**keywords,phases=phases)
        phases.check();check('measurement-after',qualified=True);phases.check()
    return code


if __name__=='__main__':raise SystemExit(main())
