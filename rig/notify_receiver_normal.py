"""Explicit original-peer passive adapter; no activation or recovery grant."""
import copy
import ipaddress
import json
import os
import pathlib
import re
import runpy
import time
import uuid

import host_peer as hp
from cold_boot import traffic_proof, forwarding_proof
from daemon_recovery import identities
from dhcp_wire import active_leases, verified_clients
from endurance import capture_sticky
from host_underlay import decode, read_file
from lab_session import LabSession
from measurement_quality import process_identity
from network_recovery import platform_identities
from notify_receiver_trace import PAIRED_LIMITS, LIMITS, build, _exact
from notify_receiver_window import ReceiverWindow, OUTER_SECONDS, RESTORE_RESERVE, root_path, two_restarted, generation
from rig_cases import RIG, plan_case
from rig_runner import source_hashes, run_case
from scale_state import ReferenceState
from topology_owned_boot import OriginalPeerIdentityGuard


def owner_mode(original, mode, peer_path, peer_sha):
    if type(original) is not bool or mode not in ('passive', 'reconnect'):
        raise ValueError('explicit receiver owner and mode required')
    if original:
        if mode != 'passive' or peer_path is not None or peer_sha is not None:
            raise ValueError('original peer requires passive mode without managed profile')
    elif not peer_path or not peer_sha:
        raise ValueError('managed receiver requires exact profile and SHA')
    return original


def fixed_processes(rows):
    """Exact current agent/platform census for the pinned guest batch."""
    if not isinstance(rows, dict) or set(rows) != {'agentd', 'netifd', 'ubusd'}:
        raise ValueError('ordinary fixed process census unread')
    seen = set()
    for name, row in rows.items():
        if (not isinstance(row, dict) or set(row) != {'pid', 'startTicks', 'argv', 'uids'}
                or type(row['pid']) is not int or row['pid'] < 1
                or not isinstance(row['startTicks'], str) or re.fullmatch('[0-9]+', row['startTicks']) is None
                or not isinstance(row['argv'], list) or len(row['argv']) < 2
                or row['argv'][-1] != '' or any(type(v) is not str or '\x00' in v for v in row['argv'])
                or len('\x00'.join(row['argv']).encode()) > 512 or row['pid'] in seen
                or not isinstance(row['uids'], list) or len(row['uids']) != 4
                or any(type(uid) is not int or not 0 <= uid < 4294967295 for uid in row['uids'])):
            raise ValueError('ordinary fixed PID/start/argv unread')
        seen.add(row['pid'])
        if name == 'agentd':
            expected=['/usr/bin/ucode', '-R', '-S', '/usr/share/bm/agentd.uc', '']
            if not _exact(row['argv'], expected):raise ValueError('ordinary agent argv differs')
            if row['uids'] != [0, 0, 0, 0]:raise ValueError('ordinary agent must remain root')
        elif row['argv'][0] != '/sbin/'+name:
            raise ValueError('ordinary platform argv differs')
    return copy.deepcopy(rows)


def census(state):
    identities(state['daemons']);platform_identities(state['platform'])
    rows={row['name']:row for row in state['daemons']+state['platform']}
    result={}
    for name in ('agentd','netifd','ubusd'):
        path,start=process_identity(rows[name])
        uid_rows=re.findall(r'^Uid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]*$',
                            rows[name].get('status') or '', re.M)
        if len(uid_rows) != 1:raise ValueError('ordinary process UID census unread or ambiguous')
        result[name]=dict(pid=int(path.split('/')[-1]),startTicks=str(start),argv=rows[name]['cmdline'].split()+[''],
                          uids=[int(uid) for uid in uid_rows[0]])
    return fixed_processes(result)


def generation_proof(original, current, phase, *, diagnostic=None, receivers=None):
    if platform_identities(original['platform']) != platform_identities(current['platform']):
        raise ValueError('ordinary netifd/ubusd generation changed')
    if phase == 'original-before':
        if identities(original['daemons']) != identities(current['daemons']):raise ValueError('ordinary original daemon changed')
    elif phase == 'diagnostic-before':
        two_restarted(original['daemons'],current['daemons'])
        actual=identities(current['daemons'])
        if not isinstance(receivers,dict) or set(receivers)!={'pppoe','wanbind'}:raise ValueError('ordinary prepared receiver census missing')
        for role,name in (('pppoe','pppoed'),('wanbind','wanbindd')):
            gen=receivers[role]
            generation(gen,role,current['snapshot']['boot'].strip())
            if actual[name]!=('/proc/'+str(gen['pid']),int(gen['startTicks'])):raise ValueError('ordinary diagnostic receiver generation differs')
    elif phase == 'diagnostic-after':
        if diagnostic is None or identities(diagnostic['daemons']) != identities(current['daemons']):
            raise ValueError('ordinary receiver/agent generation changed during recording')
    elif phase == 'original-after':
        if diagnostic is None:raise ValueError('ordinary diagnostic generation unproved')
        two_restarted(diagnostic['daemons'],current['daemons'])
    else:raise ValueError('ordinary functional phase unknown')
    return dict(phase=phase,platform=census(current),diagnosticReceiverRestarts=phase in ('diagnostic-before','original-after'))


class OriginalReceiverWindow(ReceiverWindow):
    """Reuse tested source staging/restore, with an actual original host owner."""
    def __init__(self,profile,loaded,wire_pin,source,manifest_sha,out,report,lease):
        if loaded is not None or report.get('ordinaryOperation') is not True or report.get('mode')!='passive':
            raise ValueError('explicit original passive owner required; no descriptor adoption')
        self.profile,self.loaded,self.wire_pin,self.out,self.report,self.lease=profile,None,wire_pin,pathlib.Path(out),report,lease
        self.deadline=time.monotonic()+OUTER_SECONDS
        self.vm=LabSession(profile,self.out,report)
        self.guard_peer=OriginalPeerIdentityGuard(self.vm,lease)
        self.owner=uuid.uuid4().hex;self.boot=self.guard_peer.initial_boot;self.tools=source_hashes()
        self.source=pathlib.Path(source);self.manifest_sha=manifest_sha
        self.manifest_pin=read_file(self.source.parent/'source-hashes.json',8<<20)[1]
        self.profile_pin=read_file(profile['profilePath'],1<<20)[1]
        if (self.manifest_pin['sha256']!=manifest_sha or self.profile_pin!=report['inputs']['profile']):
            raise ValueError('ordinary source/profile pin differs')
        self.root=root_path(self.vm.remote+'/notify-receiver')
        self.originals={};self.receivers={};self.functions=[];self.leg_children=[];self.commands=[];self.counter=0;self.armed=False;self.restore_needed=False
        self.capture_limits=copy.deepcopy(PAIRED_LIMITS)
        self.variant=build(source,self.out/'variant',manifest_sha,receiver_root=self.root,paired=True)
        self.generated_pins={name:read_file(self.out/'variant/source'/name,1<<20)[1] for name in self.variant['outputs']}
        self.pins=dict(base=manifest_sha,variant=self.variant['variantSha256'],template=self.variant['templateSha256'])
        self.report.update(mappingPolicy=hp.strict_context(),mappingPolicyWitness=None,tools=self.tools,variant=self.variant,
            generatedPins=self.generated_pins,receiverCommands=self.commands,receiverRoot=self.root,runId=self.owner,
            originalPeerIdentity=copy.deepcopy(self.guard_peer.expected),guestBootId=self.boot,
            acceptance=False,liveReady=False,measurementComplete=False,sharedReceiverLimits=copy.deepcopy(LIMITS),perReceiverLimits=self.capture_limits,
            metrics=dict(sourcePublished=None,brokerForwarded=None,deliveryDrop=None,globalBacklog=None,sourceToCallbackLatency=None),
            unknownMetricReasons=dict(sourcePublished='no full source stream',brokerForwarded='no full broker stream',
                deliveryDrop='no source/recipient census join',globalBacklog='no queue oracle',sourceToCallbackLatency='no uniquely joined full source frame'))
        self.remaining();self.guard('ordinary-constructor-closing')

    def _full_guard(self,label):
        super()._full_guard(label)
        if read_file(self.profile_pin['path'],1<<20)[1]!=self.profile_pin:raise ValueError('ordinary profile changed')

    def critical_guard(self,label):
        super().critical_guard(label)
        if read_file(self.profile_pin['path'],1<<20)[1]!=self.profile_pin:raise ValueError('ordinary critical profile changed')

    def batch(self,mode,*,phase=None,deadline):
        if mode not in ('arm','check','status') or phase is not None:raise ValueError('ordinary receiver forbids WAN mutation')
        return super().batch(mode,phase=phase,deadline=deadline)

    def functional(self,label,reference,recovery=False):
        if label not in ('original-before','diagnostic-before','diagnostic-after','original-after'):
            raise ValueError('ordinary functional phase unknown')
        directory=self.out/label;directory.mkdir(mode=0o700)
        report=dict(mappingPolicy=hp.strict_context(),mappingPolicyWitness=None,complete=False,acceptance=False)
        save=lambda:self.publish(directory/'result.json',report)
        console=hp.BoundedConsole(self.profile,directory,report)
        host=hp.ReadCommands(directory,seconds=min(900,self.remaining(recovery)))
        workload=OriginalReceiverWorkload(self,console,host,report,save,recovery)
        self.functions.append((workload,host,report))
        self.guard(label+'-before')
        ready=workload.state('before',reference)
        base=getattr(self,'original_state',ready)
        generation_proof(base,ready,label,diagnostic=getattr(self,'diagnostic_state',None),receivers=self.receivers)
        raw,flow_pin=workload.flows(ready)
        after=workload.state('after-flows',ready)
        if identities(ready['daemons'])!=identities(after['daemons']) or platform_identities(ready['platform'])!=platform_identities(after['platform']):
            raise ValueError('ordinary process generation changed across traffic')
        proof=generation_proof(base,after,label,diagnostic=getattr(self,'diagnostic_state',None),receivers=self.receivers)
        self.guard(label+'-after')
        report.update(complete=True,receiverTrafficClosure=dict(forwarding=forwarding_proof(raw,ready,
            dict(path=self.wire_pin['path'],sha256=self.wire_pin['sha256'])),afterTraffic=traffic_proof(ready,after)),
            originalGenerationProof=proof,forwardingRaw=flow_pin)
        workload.closing_pins();save();self.guard(label+'-publication-final')
        self.report[label]=read_file(directory/'result.json',hp.WORKLOAD_BYTES)[1];self.artifact_budget()
        if label=='original-before':self.original_state=copy.deepcopy(after)
        if label=='diagnostic-before':
            self.fixed_processes=census(after)
            self.report['ordinaryFixedProcesses']=copy.deepcopy(self.fixed_processes)
            self.save()
        return after


class OriginalReceiverWorkload:
    """Existing bounded IO/full reference/sticky/flow oracles, with no trial object."""
    def __init__(self,owner,console,host,report,save,recovery):
        self.owner,self.report,self.save,self.recovery=owner,report,save,recovery
        self.io=hp.WorkloadIO(console.out,report,save,host)
        self.io.deadline=min(self.io.deadline,owner.deadline-(0 if recovery else RESTORE_RESERVE))
        self.vm=hp.WorkloadVM(console,self.io)
        self.vm.report,self.vm.save,self.vm.ssh=report,save,console.ssh
        self.reader=ReferenceState(self.vm,500,1000,compact=True)
        self.scope=runpy.run_path(str(RIG/'backend-window.py'))['measurement_process_scope']
        self.pins=[]

    def state(self,label,reference):
        with self.scope(min(60,self.owner.remaining(self.recovery)),'scale'):
            self.io.phase_deadline=min(self.io.deadline,time.monotonic()+60)
            self.owner.guard(label+'-state-before')
            state=self.reader.read(label)
            state=capture_sticky(self.vm,self.reader,label,state)
            raw,wire=hp.pinned_workload_json(self.owner.wire_pin['path'],self.owner.wire_pin['sha256'])
            if wire!=self.owner.wire_pin:raise ValueError('ordinary ACK identity changed')
            hp.workload_inputs(state,raw)
            leases=self.vm.read(label+'-current-leases','cat /tmp/dhcp.leases').decode('ascii')
            now=self.vm.read(label+'-server-time','date +%s').decode('ascii')
            if re.fullmatch('[0-9]+\n',now) is None:raise ValueError('ordinary lease server time unread')
            verified_clients(raw,ipaddress.ip_interface('10.10.0.1/21'),self.owner.boot,1000,active_leases(leases,int(now)))
            if state['snapshot']['boot'].strip()!=self.owner.boot:raise ValueError('ordinary workload guest boot differs')
            proof=traffic_proof(state if reference is None else reference,state)
            self.owner.guard(label+'-state-after')
            row=dict(state=read_file(self.vm.out/(label+'-sticky-closing-state.json'),hp.WORKLOAD_BYTES)[1],kernel=proof,currentLeases=True)
            self.report.setdefault('states',{})[label]=row;self.pins.append(row['state']);self.save()
            return state

    def flows(self,ready):
        with self.scope(min(120,self.owner.remaining(self.recovery)),'scale'):
            self.io.phase_deadline=min(self.io.deadline,time.monotonic()+120)
            self.owner.guard('ordinary-forwarding-before')
            if self.io.used()+10*1024**2>hp.WORKLOAD_ARTIFACT_LIMIT:
                raise ValueError('ordinary forwarding artifact reserve exhausted before child')
            directory=self.vm.out/'forwarding'
            options=dict(wan=500,lan=1000,maintenance=True,wire_clients=self.owner.wire_pin['path'],existing_clients_only=True)
            plan=plan_case('forwarding',self.owner.profile,options,directory/'raw.json')
            plan['originalTimeoutSeconds']=plan['timeoutSeconds'];plan['timeoutSeconds']=120
            def execute(argv,stdout,stderr,timeout,mode,role):
                if role!='scale' or mode!='maintenance':raise ValueError('ordinary forwarding child scope differs')
                self.owner.guard('ordinary-forwarding-dispatch')
                result=self.io.execute('ordinary-forwarding',argv,seconds=min(timeout,120),mode=mode,directory=directory)
                read_file(directory/'raw.json',hp.WORKLOAD_BYTES)
                for path,body in ((stdout,result.stdout),(stderr,result.stderr)):
                    with path.open('xb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
                size=self.io.directory_bytes(directory)
                if size>hp.WORKLOAD_BYTES or self.io.used()+size>hp.WORKLOAD_ARTIFACT_LIMIT:raise ValueError('ordinary forwarding artifact cap')
                return result.returncode
            result=run_case(plan,self.owner.profile,directory,options,executor=execute,lock_descriptor=self.owner.lease)
            size=self.io.directory_bytes(directory);self.io.extra_bytes+=size
            if size>hp.WORKLOAD_BYTES or self.io.used()>hp.WORKLOAD_ARTIFACT_LIMIT:raise ValueError('ordinary closed forwarding artifact cap')
            if result.get('complete') is not True:raise ValueError('ordinary full forwarding failed')
            raw,pin=hp.pinned_workload_json(directory/'raw.json',result.get('rawSha256'))
            forwarding_proof(raw,ready,dict(path=self.owner.wire_pin['path'],sha256=self.owner.wire_pin['sha256']))
            self.pins.extend([pin,read_file(directory/'result.json',hp.WORKLOAD_BYTES)[1]])
            self.owner.guard('ordinary-forwarding-after');self.save();return raw,pin

    def closing_pins(self):
        for row in self.report.get('stickyWitnesses',[]):
            if row.get('complete') is not True:raise ValueError('ordinary sticky boundary incomplete')
            for name in ('openingState','cacheState','closingState'):
                pin=row[name]
                if read_file(pin['path'],hp.WORKLOAD_BYTES)[1]!=pin:raise ValueError('ordinary sticky artifact changed')
        for pin in self.pins:
            if read_file(pin['path'],hp.WORKLOAD_BYTES)[1]!=pin:raise ValueError('ordinary functional artifact changed')
