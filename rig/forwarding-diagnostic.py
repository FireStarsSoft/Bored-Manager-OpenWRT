#!/usr/bin/env python3
"""Sample pass/CPU/FD timing during real forwarding on bm-scale-s500 :2222.

Uses a bounded guest observer and host JSONL records. This is diagnostic, not
a performance acceptance run; it never resets counters or changes firmware.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import subprocess
import threading
import time

from lab_session import LabSession
from flow_capture import FlowCapture, indices, select_clients
from flow_process import FlowProcessCapture
from host_neighbors import snapshot as host_neighbors,compare as neighbor_delta
from network_recovery import kernel_proof
from pass_observer import analyze
from peer_state import read_peer_state
from rig_cases import RIG,load_profile,plan_case
from rig_runner import execute,fingerprint,run_case,save_json,source_hashes,target_lock
from scale_state import ReferenceState


def passive_wait(capture, seconds, *, clock=None):
    """One finite interval; an exited observer never grants another interval."""
    clock = clock or time.monotonic
    deadline = clock() + seconds
    while True:
        if capture.process is None or capture.process.poll() is not None:
            raise ValueError('passive observer exited before requested interval')
        remaining = deadline - clock()
        if remaining <= 0:
            return
        if capture.stop.wait(min(1, remaining)):
            raise ValueError('passive observer stopped before requested interval')


def passive_observation(vm, reader, profile, out, report, seconds):
    """Reuse the existing capture in one lease, without any forwarding case."""
    if type(seconds) is not int or not 120 <= seconds <= 840:
        raise ValueError('passive seconds must be an integer from 120..840')
    from pass_capture import PassCapture
    from rig_runner import verify_target_lock
    capture = None
    before = None
    report.update(mode='passive', requestedPassiveSeconds=seconds,
                  injectedForwarding=False, passiveIntervalComplete=False,
                  observerComplete=False, observerKitRemoved=False,
                  flowVerification='NOTRUN', causalAttribution=False)
    with target_lock(profile) as lease:
        def guard(label):
            verify_target_lock(profile, lease)
            vm.ownership()
            if source_hashes() != report['toolHashes']:
                raise ValueError('passive observer source changed: ' + label)
        try:
            guard('opening')
            report['hostNeighborsBefore'] = host_neighbors()
            before = reader.read('before')
            capture = PassCapture(vm, out, guard=guard)
            capture.start()
            passive_wait(capture, seconds)
            report['passiveIntervalComplete'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = f'{type(error).__name__}: {error}'
        finally:
            if capture is not None:
                try:
                    report['passDiagnostic'] = capture.finish()
                    report['observerComplete'] = report['passDiagnostic']['complete'] is True
                    report['analysis'] = report['passDiagnostic'].get('guest')
                    # Only the marker in this exact owned capture directory is removed.
                    # rmdir refuses any unexpected remaining member.
                    if capture.process is not None:
                        if capture.process.poll() is None or (capture.thread is not None and capture.thread.is_alive()):
                            raise ValueError('passive observer children are not closed')
                        guard('observer-kit-closing')
                        vm.run('passive-observer-kit-cleanup',
                               'rm -f ' + capture.marker + ' && rmdir ' + vm.remote,
                               timeout=15)
                        report['observerKitRemoved'] = True
                except (Exception, KeyboardInterrupt) as error:
                    report['observerCleanupError'] = f'{type(error).__name__}: {error}'
            try:
                if before is not None:
                    guard('closing')
                    after = reader.read('after')
                    vm.check('same guest boot', before['snapshot']['boot'] == after['snapshot']['boot'])
                    for key in ['config', 'packages', 'firmware', 'module', 'native', 'luci',
                                'networkInit', 'nft', 'publishers']:
                        vm.check('same ' + key, before['snapshot'][key] == after['snapshot'][key])
                    report['kernelProof'] = kernel_proof(before['snapshot'], after['snapshot'],
                                                        before['inventory'], after['inventory'],
                                                        require_recreated=False)
                report['hostNeighborsAfter'] = host_neighbors()
                report['hostNeighborDelta'] = neighbor_delta(report['hostNeighborsBefore'], report['hostNeighborsAfter'])
                report['inputsUnchanged'] = (report['toolHashes'] == source_hashes()
                    and report['profileSha256'] == fingerprint(profile['profilePath'])
                    and report['wireSha256'] == fingerprint(report['wirePath']))
                report['complete'] = (report['passiveIntervalComplete'] and report['observerComplete']
                    and report['observerKitRemoved'] and before is not None
                    and report['hostNeighborDelta']['table_fulls'] == 0
                    and report['inputsUnchanged'] and not report.get('error')
                    and not report.get('observerCleanupError'))
            except (Exception, KeyboardInterrupt) as error:
                report['closingError'] = f'{type(error).__name__}: {error}'
                report['complete'] = False
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
            vm.save()
    print(json.dumps({key: report.get(key) for key in ['complete', 'acceptance', 'error', 'analysis']}))
    return 0 if report['complete'] else 1


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out','wire-clients']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--maintenance',action='store_true');parser.add_argument('--plan',action='store_true')
    parser.add_argument('--rounds',type=int,default=1,help='1..3 repeated forwarding sweeps within the unchanged 900-second observer bound')
    parser.add_argument('--capture-clients', help='capture TCP headers for 1..8 indices; all 1000 clients still send traffic')
    parser.add_argument('--capture-process', action='store_true', help='read only the owned forwarding process stacks and TCP queues')
    parser.add_argument('--capture-all-links', action='store_true', help='capture only the selected rig TCP addresses across all links')
    parser.add_argument('--client-order', choices=['forward','reverse'], default='forward')
    parser.add_argument('--passive-seconds', type=int, default=0,
                        help='0 keeps forwarding; 120..840 observes existing passes without traffic')
    args=parser.parse_args();profile=load_profile(args.profile)
    if args.passive_seconds != 0 and not 120 <= args.passive_seconds <= 840:
        parser.error('passive seconds must be 0 or 120..840')
    if args.passive_seconds and (args.rounds != 1 or args.capture_clients or args.capture_process
                                or args.capture_all_links or args.client_order != 'forward'):
        parser.error('passive observation refuses forwarding rounds/captures/client order')
    try: selected_indices = indices(args.capture_clients) if args.capture_clients else []
    except ValueError as error: parser.error(str(error))
    if args.capture_all_links and not selected_indices: parser.error('--capture-all-links requires --capture-clients')
    if profile['role']!='scale' or not args.maintenance or (not args.plan and os.geteuid()!=0):
        parser.error('root isolated bm-scale-s500 :2222 with --maintenance; --plan is offline')
    if not 1<=args.rounds<=3:parser.error('forwarding rounds must be 1..3')
    out,wire=pathlib.Path(args.out).resolve(),pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not wire.is_file():parser.error('external new evidence path and real DHCP proof required')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],ssh='127.0.0.1:2222',
        toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),wireSha256=fingerprint(wire),
        scope='diagnostic observer overhead included; no main benchmark claim',requestedRounds=args.rounds,forwardingRuns=[],
        capturedClientIndices=selected_indices,captureAllLinks=args.capture_all_links,
        processCaptureRequested=args.capture_process,processCaptures=[],clientOrder=args.client_order)
    vm=LabSession(profile,out,report);reader=ReferenceState(vm,500,1000)
    if args.passive_seconds:
        report.update(wirePath=str(wire), mode='passive', requestedPassiveSeconds=args.passive_seconds,
                      injectedForwarding=False, flowVerification='NOTRUN', causalAttribution=False)
        if args.plan:
            report.update(planReady=True, applied=False, observerSeconds=900,
                          scheduledObservationSeconds=args.passive_seconds, forwarding=None)
            vm.save()
            return 0
        return passive_observation(vm,reader,profile,out,report,args.passive_seconds)
    options=dict(wan=500,lan=1000,maintenance=True,wire_clients=str(wire),client_order=args.client_order)
    child=out/'forwarding';plan=plan_case('forwarding',profile,options,child/'raw.json')
    if args.plan:
        report.update(planReady=True,applied=False,observerSeconds=900,forwarding=plan);vm.save();return 0
    stop=threading.Event();host_errors=[];observer=None;host=None;packets=None
    def diagnostic_execute(argv, stdout, stderr, timeout, mode, role):
        capture = None
        def start(process):
            nonlocal capture
            capture = FlowProcessCapture(stdout.parent/'process.jsonl', stdout.parent/'raw.json', RIG, process, argv)
            capture.start()
        try:
            return execute(argv,stdout,stderr,timeout,mode,role,on_start=start if args.capture_process else None)
        finally:
            if capture is not None and capture.thread is not None:
                report['processCaptures'].append(dict(path=str(capture.output), **capture.finish(),
                    sha256=fingerprint(capture.output)));vm.save()
    def host_poll(pid):
        try:
            with (out/'host.jsonl').open('x') as stream:
                for _ in range(950):
                    value=dict(at=dt.datetime.now(dt.timezone.utc).isoformat(),monotonic=time.monotonic(),
                        cpu=pathlib.Path('/proc/stat').read_text(),pressure=pathlib.Path('/proc/pressure/cpu').read_text(),
                        qemuStat=pathlib.Path(f'/proc/{pid}/stat').read_text(),memory=pathlib.Path('/proc/meminfo').read_text())
                    value['hostNeighbors']=host_neighbors()
                    stream.write(json.dumps(value)+'\n');stream.flush()
                    if stop.wait(1):break
        except Exception as error:host_errors.append(str(error))
    with target_lock(profile) as lock:
        try:
            vm.ownership();report['hostNeighborsBefore']=host_neighbors();before=reader.read('before')
            if selected_indices:
                peer = read_peer_state([row['ip'] for row in before['inventory']['sessions']], vm.root/'work')
                selected = select_clients(before['inventory']['assignments'], selected_indices, peer['kernelPeers'])
                packets = FlowCapture(out/'tcp-headers.jsonl', selected, all_links=args.capture_all_links)
                packets.start()
            vm.run('observer-stage','umask 077; mkdir '+vm.remote)
            pid=int((vm.root/'work/qemu.pid').read_text())
            host=threading.Thread(target=host_poll,args=(pid,));host.start()
            with (out/'guest.jsonl').open('xb') as stdout,(out/'guest.stderr').open('xb') as stderr:
                observer=subprocess.Popen(vm.ssh+['BM_RIG_OBSERVER_STOP='+vm.remote+'/observer-stop ucode -'],
                    stdin=subprocess.PIPE,stdout=stdout,stderr=stderr,start_new_session=True)
                observer.stdin.write((RIG/'pass-observer.uc').read_bytes());observer.stdin.close()
                deadline=time.monotonic()+20
                while time.monotonic()<deadline:
                    if observer.poll() is not None:raise ValueError('observer exited before forwarding')
                    if (out/'guest.jsonl').stat().st_size>0:break
                    time.sleep(.2)
                else:raise ValueError('observer did not emit its header')
                for index in range(args.rounds):
                    if observer.poll() is not None:raise ValueError('observer expired before forwarding sweep')
                    directory=child if args.rounds==1 else out/('forwarding-'+str(index+1))
                    planned=plan_case('forwarding',profile,options,directory/'raw.json')
                    result=run_case(planned,profile,directory,options,executor=diagnostic_execute,lock_descriptor=lock)
                    report['forwarding']=dict(complete=result['complete'],sha256=fingerprint(directory/'result.json'))
                    report['forwardingRuns'].append(dict(round=index+1,path=str(directory),**report['forwarding']));vm.save()
                    if observer.poll() is not None:raise ValueError('observer expired during forwarding sweep')
                    if not result['complete']:raise ValueError('forwarding sweep failed')
                vm.run('observer-stop','touch '+vm.remote+'/observer-stop')
                report['observerExit']=observer.wait(timeout=45)
            if report['observerExit']!=0:raise ValueError('observer did not exit successfully')
            rows=[json.loads(line) for line in (out/'guest.jsonl').read_text().splitlines()]
            report['analysis']=analyze(rows)
            after=reader.read('after')
            vm.check('same guest boot',before['snapshot']['boot']==after['snapshot']['boot'])
            for key in ['config','packages','firmware','module','native','luci','networkInit','nft','publishers']:
                vm.check('same '+key,before['snapshot'][key]==after['snapshot'][key])
            report['kernelProof']=kernel_proof(before['snapshot'],after['snapshot'],before['inventory'],after['inventory'],require_recreated=False)
            report['complete']=(len(report['forwardingRuns'])==args.rounds
                and all(row['complete'] for row in report['forwardingRuns']) and report['analysis']['collectionComplete'])
        except (Exception,KeyboardInterrupt) as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            if packets is not None and packets.thread is not None:
                report['packetCapture'] = packets.finish()
                report['complete'] = report['complete'] and report['packetCapture']['complete']
                report['packetCaptureSha256'] = fingerprint(out/'tcp-headers.jsonl')
            if observer is not None and observer.poll() is None:
                try:
                    vm.run('observer-stop-finally','touch '+vm.remote+'/observer-stop');observer.wait(timeout=45)
                except Exception as error:
                    report['observerCleanupError']=str(error);observer.terminate()
                    try:observer.wait(timeout=10)
                    except subprocess.TimeoutExpired:observer.kill();observer.wait()
            stop.set()
            if host is not None:host.join(timeout=5)
            report['hostErrors']=host_errors
            try:
                report['hostNeighborsAfter']=host_neighbors()
                report['hostNeighborDelta']=neighbor_delta(report['hostNeighborsBefore'],report['hostNeighborsAfter'])
                report['complete']=report['complete'] and report['hostNeighborDelta']['table_fulls']==0
            except Exception as error:
                report['hostNeighborError']=str(error);report['complete']=False
            report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
                and report['wireSha256']==fingerprint(wire))
            report['complete']=report['complete'] and report['inputsUnchanged'] and not host_errors and not report.get('observerCleanupError')
            if args.capture_process:
                report['complete'] = (report['complete'] and len(report['processCaptures']) == args.rounds
                    and all(row['complete'] for row in report['processCaptures']))
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','acceptance','error','analysis']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
