#!/usr/bin/env python3
"""Reversible 501 WAN / 1001 IP warning-only test on bm-scale-s500 :2222.

Adds one pool WAN and one static/direct IP to the existing 500/1000 rig.
This is a functional boundary check, not multi-LAN or endurance acceptance.
"""
import argparse
import datetime as dt
import io
import json
import os
import pathlib
import re
import runpy
import shlex
import subprocess
import tarfile
import time

from boundary_transport import StaticClient, exchange
from cold_boot import sticky_proof
from lab_session import LabSession, digest
from luci_window import watchdog_script
from network_recovery import kernel_proof
from reconnect_proof import mappings
from rig_cases import RIG, load_profile, plan_case
from rig_runner import fingerprint, run_case, save_json, source_hashes, target_lock
from scale_state import ReferenceState, PendingWorkload, PendingReferenceAudit, reference_interface_audit, reference_binder_audit
from support_boundary import CLIENT, fixture, accepted_warning, boundary_kernel, applied_proved, cleanup_pool_args, observe_applied, reconnect_scope, recovery_script, support_counts, unchanged_reference, reference_reconnect_kernel
from vm_trace import TraceSession, ROLES
from peer_listener import PeerListener
from transition_readiness import TransitionReadiness, boundary_effective_mac, ready_boundary_inventory, restored_boundary_nft, pending_boundary_cohort

PAGE=runpy.run_path(str(RIG/'transport-vm.py'))['validate_page']
DIAGNOSTICS=runpy.run_path(str(RIG/'diagnose-vm.py'))
CONSOLE=DIAGNOSTICS['console_snapshot']
CONFIGS=['network','firewall','bm_pppoe','bm_wanbind']
# This fixed 500-WAN reference publishes 505 logical netifd interfaces.
# The restore opt-in is tied to that fixture and its unchanged config/kernel;
# it is not a product limit or permission to accept an incomplete inventory.
RESTORED_INTERFACE_AUDIT_TOTAL=505


def restored_kernel_proof(before, current, *, allow_reconnect=False):
    unchanged_reference(before['inventory'],current['inventory']['sessions'],current['inventory']['assignments'],
        allow_reconnect=allow_reconnect)
    if allow_reconnect:
        return reference_reconnect_kernel(before['snapshot'],current['snapshot'],before['inventory'],current['inventory'])
    return kernel_proof(before['snapshot'],current['snapshot'],before['inventory'],current['inventory'],
        require_recreated=False,allow_remap=False)


def restored_firewall_proof(before, current, semantic, *, allow_reconnect=False):
    """Validate the entire restored state before allowing known fw4 settling."""
    if current.get('configSemantics') != semantic:
        raise ValueError('restoration changed configuration semantics')
    proof=restored_kernel_proof(before,current,allow_reconnect=allow_reconnect)
    for key,value in before['snapshot'].items():
        if key not in ['config','rules','routes','links','vlans','nft'] and current['snapshot'].get(key)!=value:
            raise ValueError('restoration changed '+key)
    if mappings(current['inventory'])!=mappings(before['inventory']):
        raise ValueError('restoration changed a DHCP mapping')
    audit=reference_interface_audit(current['infos']['agent']['interfaces'],RESTORED_INTERFACE_AUDIT_TOTAL)
    binder_audit=(reference_binder_audit(current['infos']['wanbind'],RESTORED_INTERFACE_AUDIT_TOTAL)
                  if allow_reconnect else None)
    restored_boundary_nft(before['snapshot']['nft'],current['snapshot']['nft'])
    if audit is not None:
        raise PendingReferenceAudit('reference interface audit pending: '+str(audit['done'])+' of '+str(audit['total']))
    if binder_audit is not None:
        raise PendingReferenceAudit('reference binder audit pending: '+str(binder_audit['done'])+' of '
            +str(binder_audit['total'])+' sweep '+str(binder_audit['sweep']))
    return proof


def boundary_page(reads,label,obj,method,field,count,extra=None,*,actual_subset=False):
    if actual_subset and (obj,method,field,count,extra) != ('bm.wanbind','assignments','assignments',1000,dict(instance='rig_clients')):
        raise ValueError('actual subset is only the explicit reference assignment cohort')
    rows=[]
    actual=count
    while len(rows)<actual:
        got=reads.call(label+'-'+str(len(rows)),obj,method,{**(extra or {}),'offset':len(rows),'limit':500})
        if actual_subset and not rows:
            actual=got.get('total') if isinstance(got,dict) else None
            if type(actual) is not int or not 1<=actual<=count:raise ValueError('actual cohort total invalid')
        one,_=PAGE(got,field,len(rows),500,actual,field=='sessions');rows.extend(one)
        if method=='bindings' and any(r.get('state')!='bound' or r.get('verified') is not True for r in one):
            raise ValueError('boundary bindings are not fully bound and kernel verified')
    if len(rows)!=actual:raise ValueError('page count differs')
    return rows


def read_boundary_state(reads,label,before,pool,binding,*,allow_reconnect=False,cleanup=False):
    """The live boundary and cleanup paths share these bounded paginated reads."""
    held_pool=manual=None
    reconnect_scope(allow_reconnect,pool,True)
    if cleanup:
        held=reads.call(label+'-pool-info','bm.pppoe','info')
        pools=[one for one in held.get('pools',[]) if one.get('id')==pool['id']]
        if len(pools)!=1:raise ValueError('fixture pool unread before removal')
        held_pool=pools[0]
    inventory=dict(sessions=boundary_page(reads,label+'-sessions','bm.pppoe','sessions','sessions',501),
        assignments=boundary_page(reads,label+'-assignments','bm.wanbind','assignments','assignments',1000,
            dict(instance='rig_clients'),actual_subset=allow_reconnect))
    if cleanup:manual=reads.call(label+'-manual','bm.wanbind','bindings',dict(source='manual',offset=0,limit=50))
    links=reads.read(label+'-links','ip -o link show').decode()
    inherited=boundary_effective_mac(pool,before['snapshot']['links'],links) if pool['carrier_mode']=='direct' else None
    if len(inventory['assignments'])<1000:
        if cleanup:
            # A missing reference client cannot hide a changed fixture that
            # was already observed. No force-delete is authorized by pending.
            expected={k:pool[k] for k in ['id','mode','prefix','carrier','carrier_mode','mac_mode','username','zone','table_base']}
            expected.update(hasPassword=True,members=1,memberList=[dict(vlan=pool['members'][0]['vlan'],username='')])
            if (any(held_pool.get(k)!=v for k,v in expected.items()) or not isinstance(manual,dict)
                    or type(manual.get('total')) is not int or manual['total']!=0
                    or manual.get('bindings')!=[] or manual.get('capped') is not False):
                raise ValueError('partial cohort cannot hide a changed or referenced fixture pool')
        pending_boundary_cohort(before['inventory'],inventory,inherited)
    def identity(checked):
        if cleanup:return cleanup_pool_args(before['inventory'],checked['sessions'],checked['assignments'],
            held_pool,manual,pool,binding,allow_reconnect=allow_reconnect)
        return unchanged_reference(before['inventory'],checked['sessions'],checked['assignments'],allow_reconnect=allow_reconnect)
    ready_boundary_inventory(before['inventory'],inventory,identity,inherited)
    bindings=None
    if not cleanup:
        bindings=boundary_page(reads,label+'-bindings','bm.wanbind','bindings','bindings',1001)
        if len({r['id'] for r in bindings})!=1001 or len({r['ip'] for r in bindings})!=1001:
            raise ValueError('incomplete or duplicate boundary binding identities')
        direct=[r for r in bindings if r.get('id')==binding['id']]
        if len(direct)!=1 or any(direct[0].get(k)!=binding[k] for k in ['ip','wan','pref','table']):
            raise ValueError('one exact static binding required')
    kernel=dict(links=links)
    if not cleanup or allow_reconnect:
        kernel.update({key:reads.read(label+'-'+key,command).decode() for key,command in
            [('rules','ip -4 rule show'),('routes','ip -4 route show table all'),('vlans','cat /proc/net/vlan/config')]})
    return dict(inventory=inventory,snapshot=kernel,bindings=bindings,pool=held_pool,manual=manual,inheritedMac=inherited)


def boundary_state_proof(before,value,pool,binding,*,allow_reconnect=False,cleanup=False):
    if cleanup:
        args=cleanup_pool_args(before['inventory'],value['inventory']['sessions'],value['inventory']['assignments'],
            value['pool'],value['manual'],pool,binding,allow_reconnect=allow_reconnect)
        if allow_reconnect:
            boundary_kernel(before['snapshot'],value['snapshot'],before['inventory'],value['inventory']['sessions'],
                value['inventory']['assignments'],binding,allow_reconnect=True,binding_present=False)
        return args
    return boundary_kernel(before['snapshot'],value['snapshot'],before['inventory'],value['inventory']['sessions'],
        value['inventory']['assignments'],binding,allow_reconnect=allow_reconnect)


def completed(report):
    return (report.get('boundaryProved') is True and report.get('restored') is True
        and report.get('staticClientRestored') is True and report.get('watchdogExited') is True
        and report.get('watchdogFired') is False and report.get('inputsUnchanged') is True
        and report.get('emergencyUsed') is False and report.get('staticForwarding',{}).get('complete') is True
        and report.get('appliedFirewallProved') is True and applied_proved(report)
        and len(report.get('children',[]))==2 and all(x.get('complete') is True for x in report['children'])
        and not any(report.get(k) for k in ['error','recoveryError','hostRecoveryError','provenanceError']))


def applied_observation(vm, phase, boot, require_healthy=True):
    return observe_applied(vm,phase,boot,DIAGNOSTICS['console_command'],DIAGNOSTICS['console_results'],DIAGNOSTICS['input_branches'],require_healthy)


def failure_diagnostics(vm, boot):
    # Preserve the primary failure even when these read-only diagnostics fail.
    # The applied snapshot is always attempted before the existing fw4 print.
    try:applied_observation(vm,'failure',boot,require_healthy=False)
    except (Exception,KeyboardInterrupt) as error:
        vm.report['failureAppliedError']=type(error).__name__+': '+str(error)
    vm.save()
    try:vm.report['failureConsole']=CONSOLE(vm,'failure-diagnostics',firmware_inputs=True)
    except (Exception,KeyboardInterrupt) as error:
        vm.report['failureConsoleError']=type(error).__name__+': '+str(error)
    vm.save()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out','wire-clients']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--maintenance',action='store_true');parser.add_argument('--plan',action='store_true')
    parser.add_argument('--strace-bin',help='optional previously verified musl strace; capture bounded diagnostics only on failure')
    parser.add_argument('--carrier-mode',choices=['direct','vlan'],default='direct',help='direct uses slot1 on the shared parent; vlan uses the unused tag601')
    parser.add_argument('--allow-reference-reconnect',action='store_true',help='explicit first direct/inherit maintenance transition; preserve logical mappings and prove current PPP addresses')
    args=parser.parse_args();profile=load_profile(args.profile)
    POOL,BINDING=fixture(args.carrier_mode)
    if profile['role']!='scale' or not args.maintenance or (not args.plan and os.geteuid()!=0):
        parser.error('only root isolated bm-scale-s500 :2222 with --maintenance; --plan needs no root')
    try:reconnect_scope(args.allow_reference_reconnect,POOL,args.maintenance)
    except ValueError as error:parser.error(str(error))
    out,wire=pathlib.Path(args.out).resolve(),pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not wire.is_file():parser.error('new external evidence and real DHCP proof required')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    peer=PeerListener(profile['rigRoot'],args.carrier_mode,out)
    report=dict(schema=1,case='support-boundary',complete=False,target=profile['name'],ssh='127.0.0.1:2222',
        requestedLoad=dict(wan=501,lan=1001,dhcp=1000,static=1),calibrated=False,children=[],
        carrierMode=args.carrier_mode,fixture=dict(pool=POOL,binding=BINDING),
        referenceReconnectAllowed=args.allow_reference_reconnect,
        boundaryProved=False,restored=False,staticClientRestored=False,emergencyUsed=False,appliedFirewallProved=False,
        toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),wireSha256=fingerprint(wire),
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),scope='two pools, one LAN; no 24h or throughput claim')
    vm=LabSession(profile,out,report);reader=ReferenceState(vm,500,1000)
    static=StaticClient(vm.root/'work',out/'static-client.json')
    report['staticClientOwnership']=static.report
    report['staticClientJournal']=str(static.journal)
    tracer=TraceSession(vm,args.strace_bin) if args.strace_bin else None
    if args.plan:
        report.update(planReady=True,applied=False,plan=dict(pool=POOL,binding=BINDING,client=CLIENT,
            steps=['verify baseline/console/private backup','arm recovery','observe applied firewall and check warning before adding one WAN',
                   'observe applied firewall after existing WAN readiness',
                   'check warning and add static/direct IP','read all pages and kernel state','prove 2002 TCP/UDP flows',
                   'remove only test binding and pool','prove applied firewall, semantic and kernel restoration','restore formatting and disarm']))
        vm.save();print(json.dumps(dict(planReady=True,applied=False)));return 0
    armed=False;changed=False;before=None;semantic=None;pool_attempted=False;binding_attempted=False
    log_reader=None;log_streams=[]
    readiness=None;cleanup_readiness=None;readiness_handles=[]
    options=dict(wan=500,lan=1000,maintenance=True,wire_clients=str(wire))

    def readiness_phase(label,previous=None):
        value=TransitionReadiness(vm,label,previous=previous)
        readiness_handles.append(value)
        report.setdefault('transitionReadiness',{})[label]=value.report;vm.save()
        return value

    def boundary_state(reads,label):
        return read_boundary_state(reads,label,before,POOL,BINDING,allow_reconnect=args.allow_reference_reconnect)

    def boundary_proof(value):
        return boundary_state_proof(before,value,POOL,BINDING,allow_reconnect=args.allow_reference_reconnect)

    def semantics(label):
        # Hash private configuration exports; do not copy credentials to logs.
        command='set -eu; for p in '+' '.join(CONFIGS)+'; do uci export "$p" | sha256sum; done'
        return vm.read(label,command)

    def capacity(label,wan,lan):
        end=time.monotonic()+120;attempt=0
        while True:
            # Network reload may briefly reset SSH even after an acknowledged
            # pool mutation. Retry reads only, within this fixed deadline.
            raw=vm.run(label+'-'+str(attempt),'ubus -t 15 call bm.agent capacity {}',timeout=25,expected=None)
            try:got=json.loads(raw.stdout) if raw.returncode==0 else {}
            except ValueError:got={}
            try:return support_counts(got,wan,lan)
            except ValueError:
                if time.monotonic()>end:raise
                attempt+=1;time.sleep(2)

    def reference(label):
        end=time.monotonic()+180;attempt=0
        while True:
            try:return reader.read(label+'-'+str(attempt))
            except (PendingWorkload,ValueError):
                if time.monotonic()>end:raise
                attempt+=1;time.sleep(3)

    def forwarding(label,lock):
        directory=out/label
        plan=plan_case('forwarding',profile,options,directory/'raw.json')
        result=run_case(plan,profile,directory,options,lock_descriptor=lock)
        report['children'].append(dict(label=label,complete=result['complete'],sha256=fingerprint(directory/'result.json')))
        vm.check(label+' complete',result['complete'])

    def write(label,obj,method,body):
        # A long call can outlive SSH; mark its intent BEFORE sending it and
        # inspect state in finally rather than replaying a timed-out mutation.
        vm.save()
        got=json.loads(vm.run(label,'ubus -t 120 call '+obj+' '+method+' '+shlex.quote(json.dumps(body)),timeout=140).stdout)
        vm.check(label+' accepted',got.get('ok') is True)
        return got

    def pool_payload():
        # Both pool_check and pool_create consume/unlink their payload.
        payload=vm.read('payload-path','umask 077; mktemp /tmp/bm-pool.XXXXXX').decode().strip()
        if not re.fullmatch(r'/tmp/bm-pool\.[A-Za-z0-9]+',payload):raise ValueError('unexpected payload path')
        vm.run('pool-payload','cat > '+payload,json.dumps(POOL).encode())
        return dict(id=POOL['id'],source=payload)

    def watch_disarm():
        fired=vm.read('watchdog-state','if [ -e '+vm.remote+'/watchdog-fired ]; then echo fired; else echo untouched; fi').strip()
        report['watchdogFired']=fired==b'fired';vm.check('watchdog did not fire',fired==b'untouched')
        vm.run('disarm','touch '+vm.remote+'/disarm');time.sleep(3)
        pid=vm.read('watchdog-pid','cat '+vm.remote+'/watchdog.pid').decode().strip()
        vm.check('numeric watchdog PID',pid.isdigit());vm.run('watchdog-exited','test ! -d /proc/'+pid)
        report['watchdogExited']=True

    def section_exists(method,section):
        end=time.monotonic()+45;attempt=0
        while True:
            value=vm.run('exists-'+method+'-'+str(attempt),'uci -q get '+section,expected=None)
            if value.returncode in [0,1]:return value.returncode==0
            if time.monotonic()>end:raise ValueError('cannot determine cleanup state after 45 seconds')
            attempt+=1;time.sleep(2)

    with target_lock(profile) as lock:
        try:
            vm.ownership();static.preflight()
            board=vm.call('board','system','board')
            vm.check('pinned reference firmware',board.get('hostname')==vm.hostname and 'QEMU' in board.get('model','')
                and board.get('release',{}).get('version')=='25.12.5' and board['release'].get('target')=='x86/64'
                and board['release'].get('revision')=='r33051-f5dae5ece4')
            vm.run('no-pending-config','pending=$(uci changes) && test -z "$pending" && test "$(uci get bm_agent.main.native)" = 0')
            before=reference('before');capacity('capacity-before',500,1000)
            until=time.monotonic()+120;attempt=0
            while True:
                saved=json.loads(vm.read('sticky-before-'+str(attempt),'cat /etc/bm/state/wanbind-rig_clients.json'))
                try:report['stickyBefore']=sticky_proof(saved,before['inventory']);break
                except ValueError:
                    if time.monotonic()>=until:raise
                    attempt+=1;time.sleep(3)
            vm.check('reference has no manual bindings',before['infos']['wanbind'].get('core',{}).get('bindings')==0)
            vm.run('unused-identities',"! uci -q get bm_pppoe.rig_boundary && ! uci -q get bm_wanbind.rig_boundary_client && ! uci -q get network."+BINDING['wan']+" && ! grep -qF '10.10.7.250' /tmp/dhcp.leases && ! ip -4 neigh show | grep -qF '10.10.7.250'")
            if args.carrier_mode=='vlan':
                vm.run('unused-vlan', '! ip link show eth2.601 && ! uci -q get network.bmd_rig_boundary_601')
            peer.prepare();report['peerListener']=peer.state;vm.save()
            semantic=semantics('config-semantics-before')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(before['snapshot']['boot'].strip()),'console-preflight')
            vm.run('stage','umask 077; mkdir '+vm.remote+' && tar -C /etc -cf '+vm.remote+'/backup.tar config bm')
            raw=subprocess.run(vm.ssh+['cat '+vm.remote+'/backup.tar'],input=b'',capture_output=True,check=True,timeout=40).stdout
            with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
                member=archive.getmember('bm/state/wanbind-rig_clients.json')
                if not member.isfile() or member.size>2*1024*1024:raise ValueError('sticky checkpoint is not a bounded regular file')
                sticky=archive.extractfile(member).read()
                report['stickyCheckpoint']=sticky_proof(json.loads(sticky),before['inventory'])
                report['stickyCheckpoint']['sha256']=digest(sticky)
            private=vm.root/'recovery'/vm.stamp;private.mkdir(mode=0o700,parents=True,exist_ok=False)
            (private/'backup.tar').write_bytes(raw);os.chmod(private/'backup.tar',0o600)
            report['privateBackup']=dict(path=str(private/'backup.tar'),sha256=digest(raw))
            script=recovery_script(vm.remote,before['snapshot']['boot'].strip(),digest(raw))
            vm.upload('switch.sh',script.encode());vm.upload('watchdog.sh',watchdog_script(vm.remote,1800).encode())
            vm.run('verify-recovery','sh -n '+vm.remote+'/watchdog.sh && sh '+vm.remote+'/switch.sh verify')
            vm.run('arm-watchdog','sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &')
            armed=True;time.sleep(1);vm.run('watchdog-alive','kill -0 $(cat '+vm.remote+'/watchdog.pid)')
            if tracer:tracer.stage()
            # Keep the original log before reconnect storms can overwrite its
            # ring buffer. This established read-only stream is never reused
            # for API calls: new-connection failures must remain observable.
            for name in ['live-syslog.stdout','live-syslog.stderr']:
                log_streams.append((out/name).open('xb'))
            log_reader=subprocess.Popen(vm.ssh+['exec logread -f'],stdin=subprocess.DEVNULL,
                stdout=log_streams[0],stderr=log_streams[1],start_new_session=True)
            time.sleep(.3)
            if log_reader.poll() is not None:raise ValueError('live syslog reader exited before pool mutation')
            report['liveSyslog']=dict(pid=log_reader.pid,startedAt=dt.datetime.now(dt.timezone.utc).isoformat());vm.save()
            # File payload retains omitted optional fields, unlike ubus
            # template defaults on inline methods. This is the CLI path.
            accepted_warning(vm.call('pool-check','bm.pppoe','pool_check',pool_payload()))
            applied_observation(vm,'before',before['snapshot']['boot'].strip())
            readiness=readiness_phase('boundary')
            readiness.pin_baseline(before['inventory'])
            pool_attempted=True;changed=True
            created=write('pool-create','bm.pppoe','pool_create',{**pool_payload(),'guard':'off'})
            vm.check('exactly one WAN created',created.get('created')==1)
            capacity('capacity-extra-wan',501,1000)
            applied_observation(vm,'settled',before['snapshot']['boot'].strip())
            accepted_warning(vm.call('bind-check','bm.wanbind','bind_check',BINDING))
            binding_attempted=True
            write('bind','bm.wanbind','bind',{**BINDING,'guard':'off'})
            capacity('capacity-exceeded',501,1001)
            settled=readiness.wait(boundary_state,boundary_proof)
            sessions=settled['inventory']['sessions']
            added=[r for r in sessions if r['section']==BINDING['wan']]
            vm.check('one extra pool WAN',len(added)==1)
            report['kernelProof']=boundary_proof(settled);save_json(out/'boundary-kernel.json',settled['snapshot'])
            forwarding('forwarding-boundary',lock)
            identity=static.prepare();vm.save()
            report['staticForwarding']=exchange(identity,added[0]['ip'],RIG);vm.save()
            capacity('capacity-after-traffic',501,1001)
            report['boundaryProved']=True
        except (Exception,KeyboardInterrupt) as error:
            report['error']=f'{type(error).__name__}: {error}';vm.save()
            if pool_attempted:
                failure_diagnostics(vm,before['snapshot']['boot'].strip())
                if tracer and tracer.staged:
                    for role in ROLES:
                        try:tracer.capture(role,'failure-trace-'+role)
                        except Exception as trace_error:
                            report.setdefault('failureTraceErrors',{})[role]=str(trace_error);vm.save()
        finally:
            if log_reader is not None:
                if log_reader.poll() is None:
                    log_reader.terminate()
                    try:log_reader.wait(timeout=5)
                    except subprocess.TimeoutExpired:log_reader.kill();log_reader.wait()
                report.setdefault('liveSyslog',{})['exit']=log_reader.returncode
            for stream in log_streams:stream.close()
            if log_streams:
                report['liveSyslog']['sha256']=fingerprint(out/'live-syslog.stdout');vm.save()
            try:static.restore();report['staticClientRestored']=True
            except Exception as error:report['hostRecoveryError']=str(error)
            if armed:
                try:
                    if readiness is not None and readiness.report.get('ready') is True:
                        # A new explicit healthy501 phase witness is captured
                        # before unbinding/deleting the fixture. The initial500
                        # table alone cannot authorize its retired session.
                        cleanup_readiness=readiness_phase('cleanup-before',readiness)
                        cleanup_readiness.wait(boundary_state,boundary_proof)
                    # Inspect uncertain writes before deciding what to undo.
                    for attempted,section,obj,method in [(binding_attempted,'bm_wanbind.rig_boundary_client','bm.wanbind','unbind'),
                                                       (pool_attempted,'bm_pppoe.rig_boundary','bm.pppoe','pool_delete')]:
                        if not attempted:continue
                        if section_exists(method,section):
                            body=dict(id=BINDING['id'],guard='off')
                            if method=='pool_delete':
                                cleanup_mappings=readiness_phase('cleanup-mappings',cleanup_readiness or readiness)
                                def cleanup_state(reads,label):
                                    return read_boundary_state(reads,label,before,POOL,BINDING,
                                        allow_reconnect=args.allow_reference_reconnect,cleanup=True)
                                def cleanup_proof(value):
                                    return boundary_state_proof(before,value,POOL,BINDING,
                                        allow_reconnect=args.allow_reference_reconnect,cleanup=True)
                                checked=cleanup_mappings.wait(cleanup_state,cleanup_proof,peer=False)
                                body=cleanup_proof(checked)
                            write('cleanup-'+method,obj,method,body)
                    firewall_readiness=readiness_phase('restored-firewall',cleanup_readiness or readiness)
                    def restored_state(reads,label):
                        value=ReferenceState(reads,500,1000,compact=True,
                            interface_audit_total=RESTORED_INTERFACE_AUDIT_TOTAL,
                            binder_audit_total=RESTORED_INTERFACE_AUDIT_TOTAL if args.allow_reference_reconnect else None).read(label)
                        value['configSemantics']=reads.read(label+'-config-semantics',
                            'set -eu; for p in '+' '.join(CONFIGS)+'; do uci export "$p" | sha256sum; done').decode()
                        return value
                    current=firewall_readiness.wait(restored_state,
                        lambda value: restored_firewall_proof(before,value,semantic.decode(),
                            allow_reconnect=args.allow_reference_reconnect),peer=False)
                    capacity('capacity-restored',500,1000)
                    applied_observation(vm,'restored',before['snapshot']['boot'].strip())
                    report['appliedFirewallProved']=applied_proved(report);vm.save()
                    vm.check('configuration semantics restored',semantics('config-semantics-restored')==semantic)
                    proof=restored_kernel_proof(before,current,allow_reconnect=args.allow_reference_reconnect)
                    save_json(out/'restored-kernel-proof.json',proof)
                    for key,value in before['snapshot'].items():
                        if key not in ['config','rules','routes','links','vlans']:
                            vm.check('restore preserves '+key,current['snapshot'][key]==value)
                    # Restore byte formatting only after API cleanup and semantic
                    # equality are proved. This is not cleanup of failed rules.
                    vm.run('restore-config-format','tar -C /etc -xf '+vm.remote+'/backup.tar '+' '.join('config/'+p for p in CONFIGS))
                    restored=reference('exact-restored')
                    vm.check('all original config bytes restored',restored['snapshot']['config']==before['snapshot']['config'])
                    vm.check('all original DHCP mappings restored',mappings(restored['inventory'])==mappings(before['inventory']))
                    if changed:
                        restored_readiness=readiness_phase('restored',cleanup_readiness or readiness)
                        def restored_check(value):
                            restored_kernel_proof(before,value,allow_reconnect=args.allow_reference_reconnect)
                            for key in before['snapshot']:
                                if key not in ['rules','routes','links','vlans'] and value['snapshot'][key]!=before['snapshot'][key]:
                                    raise ValueError('restoration changed '+key)
                            if mappings(value['inventory'])!=mappings(before['inventory']):
                                raise ValueError('restoration changed a DHCP mapping')
                        restored=restored_readiness.wait(lambda reads,label: ReferenceState(reads,500,1000,compact=True).read(label),
                            restored_check,initial=restored)
                        forwarding('forwarding-restored',lock)
                    report['restored']=True;watch_disarm()
                except (Exception,KeyboardInterrupt) as error:
                    report['recoveryError']=f'{type(error).__name__}: {error}';vm.save()
                    # The serial path remains available if SSH/netifd is lost.
                    # Reboot is an emergency restore, never a passing verdict.
                    try:
                        report['emergencyUsed']=True;vm.save()
                        vm.console('touch '+vm.remote+'/disarm; sh '+vm.remote+'/switch.sh original','emergency-restore',seconds=45)
                    except Exception as recovery_error:report['emergencyConsoleError']=str(recovery_error)
            try:
                peer.restore();report['peerListener']=peer.state
            except Exception as error:
                report['peerRecoveryError']=str(error);report['hostRecoveryError']=str(error)
            for value in readiness_handles:
                try:value.close()
                except (Exception,KeyboardInterrupt) as error:
                    report.setdefault('readinessCleanupErrors',[]).append(type(error).__name__+': '+str(error))
                    if not report.get('error'):report['error']=report['readinessCleanupErrors'][-1]
            try:
                report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
                    and report['wireSha256']==fingerprint(wire))
            except Exception as error:report['provenanceError']=str(error)
            report['complete']=completed(report);report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','boundaryProved','restored','emergencyUsed','error','recoveryError']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
