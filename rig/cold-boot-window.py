#!/usr/bin/env python3
"""Prove three graceful cold boots of bm-scale-s500 :2222 with real DHCP.

All WANs become ready before DHCPREQUESTs are sent. This deliberately tests
persisted sticky choices, not client arrivals during incomplete WAN startup.
"""
import argparse
import contextlib
import datetime as dt
import json
import os
import pathlib
import runpy
import shlex
import subprocess
import sys
import time

from cold_boot import (backup_stopped_image, baseline_completed, baseline_proof,
                        completed, poweroff_script, restored_proof, sticky_proof, traffic_proof, forwarding_proof)
from mapping_policy import kernel_transition, state_context, strict_context, validate_context
from elapsed_clock import clock_name, snapshot as clock_snapshot, interval as clock_interval
from lab_session import LabSession, digest
from guest_log import GuestLog, binding_view
from lcp_capture import LCPCapture
from peer_process import PeerProcessCapture
from peer_sessions import PeerSessionCapture
from measurement_quality import process_identity
from network_recovery import allocation_policy, kernel_proof
from reconnect_proof import selected_session
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute, fingerprint, save_json, source_hashes, target_lock, verify_target_lock
from scale_state import ReferenceState, PAGE
from transition_readiness import TransitionReadiness
from vm_boot import capture, resume, process as qemu_process
from host_underlay import ReadCommands

DHCP = runpy.run_path(str(RIG/'dhcp-boot-vm.py'))['main']


def capture_error(report, error, *, kind='log'):
    """Keep every capture failure without replacing the original boot error."""
    value = type(error).__name__+': '+str(error)
    report.setdefault(kind+'CaptureErrors', []).append(value)
    report[kind+'CaptureError'] = value
    if not report.get('error'): report['error'] = value


def binding_snapshot_before_dhcp(vm, label, *, enabled):
    """Optional synchronous reads; log-only mode must reach DHCP without them."""
    if not enabled:
        return None
    vm.read(label+'-sticky-before-dhcp', 'cat /etc/bm/state/wanbind-rig_clients.json')
    return binding_view(vm, label+'-binding-before-dhcp')


def failure_log(vm,report):
    """Failure-only bounded prefix; a read failure never replaces the cold error."""
    reader=ReadCommands(vm.out,seconds=10)
    item=report['failureLog']=dict(complete=False,maxSeconds=10,maxStdoutBytes=256*1024,maxStderrBytes=16384)
    try:
        reader.read('cold-failure-log',vm.ssh+['logread -l 2000'],256*1024)
        item['complete']=True
    except (Exception,KeyboardInterrupt) as error:item['error']=type(error).__name__+': '+str(error)[:512]
    finally:
        item.update(reads=reader.records,artifactBytes=reader.bytes)
        try:
            item['cleanup']=reader.close()
            if not item['cleanup'].get('stopped'):item['complete']=False
        except BaseException as error:item.update(complete=False,cleanupError=str(error)[:512])
        vm.save()


def main(argv=None, *, lock_descriptor=None, transition=None, deadline=None, recovery_deadline=None, forward_executor=None,
         mapping_policy_context=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'out', 'wire-clients']: parser.add_argument('--'+name, required=True)
    for name in ['wan', 'lan']: parser.add_argument('--'+name, type=int, required=True)
    parser.add_argument('--cycles', type=int, default=3)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true')
    parser.add_argument('--mapping-policy', choices=('strict', 'configured'), default='strict',
                        help='configured requires fresh fenced allocation policy; traffic phases still forbid mapping changes')
    capture_options = parser.add_mutually_exclusive_group()
    capture_options.add_argument('--capture-log', action='store_true', help='diagnostic logread history/live and binding snapshot after WAN startup, 16 MiB per cycle')
    capture_options.add_argument('--capture-log-only', action='store_true', help='diagnostic log stream without synchronous binding/sticky reads before DHCP, 16 MiB per cycle')
    parser.add_argument('--capture-lcp', action='store_true', help='standalone host-only diagnostic or with --capture-log-only; passively capture bounded LCP/PADS/PADT headers on the isolated WAN bridge/tap through shutdown and recovery')
    parser.add_argument('--lcp-wans', help='1..8 comma-separated reference WAN sections for --capture-lcp (default r5101,r5111,r5236)')
    parser.add_argument('--capture-peer', action='store_true', help='read bounded state of the owned host PPP peer; use alone for host-only diagnosis, or add --capture-log-only and optional --capture-lcp')
    parser.add_argument('--capture-peer-sessions', action='store_true', help='with --capture-peer, read owned host CLI session identities before poweroff and every 5 seconds through recovery; diagnostic only')
    parser.add_argument('--establish-baseline-from', help='Preserved failed network-window result; one preparatory boot, no acceptance credit')
    parser.add_argument('--failure-sha256', help='Exact SHA-256 of the preserved failure result')
    args = parser.parse_args(argv)
    context = strict_context()
    if mapping_policy_context is not None:
        context = validate_context(mapping_policy_context)
        if args.mapping_policy != 'configured' or context['mode'] != 'configured' or transition is None or lock_descriptor is None:
            parser.error('sealed configured context requires same-process cold composition and configured mode')
    if args.mapping_policy == 'configured' and (args.wan, args.lan) != (500, 1000):
        parser.error('configured mapping policy requires the reference 500/1000 workload')
    if args.mapping_policy == 'configured' and args.establish_baseline_from:
        parser.error('historical failed-network baseline remains a strict preparatory path')
    if transition is not None and (lock_descriptor is None or args.plan):
        parser.error('cold peer composition requires the existing borrowed lease and a live trial')
    if deadline is not None and (recovery_deadline is None or deadline>recovery_deadline):
        parser.error('ordered cold/recovery deadlines required')
    capture_logs = args.capture_log or args.capture_log_only
    if args.capture_lcp and args.capture_log:
        parser.error('--capture-lcp supports standalone host-only or --capture-log-only, not --capture-log')
    if args.capture_lcp and args.capture_peer and not args.capture_log_only:
        parser.error('--capture-lcp with peer observers requires --capture-log-only; use --capture-lcp alone to isolate the wire observer')
    if args.capture_peer and args.capture_log:
        parser.error('--capture-peer supports host-only or --capture-log-only, not --capture-log')
    if args.capture_peer_sessions and not args.capture_peer:
        parser.error('--capture-peer-sessions requires --capture-peer; this is a diagnostic window')
    if args.lcp_wans is not None and not args.capture_lcp:
        parser.error('--lcp-wans requires --capture-lcp')
    lcp_sections = (args.lcp_wans if args.lcp_wans is not None else 'r5101,r5111,r5236').split(',') if args.capture_lcp else []
    if args.capture_lcp and (not 1 <= len(lcp_sections) <= 8 or len(set(lcp_sections)) != len(lcp_sections)
            or any(section not in {'r'+str(n) for n in range(5101, 5601)} for section in lcp_sections)):
        parser.error('--lcp-wans needs1..8 unique reference sections r5101..r5600')
    profile = load_profile(args.profile)
    if not args.maintenance or (not args.plan and (os.geteuid() != 0 or not hasattr(os, 'setns'))):
        parser.error('root Linux/WSL and --maintenance required; --plan is offline')
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if not 1 <= args.cycles <= 3 or not 1 <= args.wan <= 500 or not 1 <= args.lan <= 1000:
        parser.error('cycles 1..3, WAN 1..500 and LAN clients 1..1000')
    if (args.capture_lcp or args.capture_peer) and (args.wan != 500 or args.lan != 1000):
        parser.error('--capture-lcp/--capture-peer require the reference 500-WAN/1000-client workload')
    prior_failure = None
    if args.establish_baseline_from:
        path = pathlib.Path(args.establish_baseline_from).resolve()
        if args.cycles != 1 or not path.is_file() or fingerprint(path) != args.failure_sha256:
            parser.error('baseline preparation requires one cycle and a preserved failure with its exact SHA-256')
        failed = json.loads(path.read_text())
        if (failed.get('case') != 'network-restarts' or failed.get('complete') is not False
                or failed.get('ssh') != '127.0.0.1:2222' or not failed.get('cycles')):
            parser.error('the input must be an unsuccessful scale-VM network restart, not an acceptance waiver')
        prior_failure = dict(path=str(path), sha256=args.failure_sha256)
    elif args.failure_sha256:
        parser.error('--failure-sha256 requires --establish-baseline-from')
    def prove(before, after):
        if prior_failure: return baseline_proof(before, after)
        return (restored_proof(before, after, mapping_policy=context) if args.mapping_policy == 'configured'
                else restored_proof(before, after))
    out, original_wire = pathlib.Path(args.out).resolve(), pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not original_wire.is_file(): parser.error('external evidence and real DHCP input required')
    options = {**vars(args), 'wire_clients': str(original_wire)}
    planned = plan_case('forwarding', profile, options, out/'unused.json')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = dict(schema=1, case='cold-boots', trafficClosureVersion=1, complete=False, qualified=False, restored=False,
                  target=profile['name'], ssh='127.0.0.1:2222', backend='ucode', elapsedClock=clock_name(),
                  requestedCycles=args.cycles, requestedLoad={'wan': args.wan, 'lan': args.lan}, cycles=[], children=[],
                  toolHashes=source_hashes(), profileSha256=fingerprint(args.profile), wireSha256=fingerprint(original_wire),
                  startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                  diagnostic=capture_logs or args.capture_peer or args.capture_lcp,
                  captureMode='binding-and-log' if args.capture_log else 'log-only' if args.capture_log_only else 'peer-only' if args.capture_peer else 'lcp-only' if args.capture_lcp else 'none',
                  lcpCaptureRequested=args.capture_lcp,
                  peerCaptureRequested=args.capture_peer,
                  peerSessionsCaptureRequested=args.capture_peer_sessions,
                  transitionReadinessRequested=args.wan == 500 and args.lan == 1000,
                  lcpSelectedSections=lcp_sections,
                  qualification='one topology; all WANs ready before DHCP renewal; not endurance or early-client startup')
    if args.mapping_policy == 'configured': report['mappingPolicyMode'] = 'configured'
    if prior_failure:
        report.update(case='baseline-after-failed-network-restart', priorFailure=prior_failure,
                      baselineReady=False, networkRecoveryAccepted=False,
                      qualification='preparation only; known main/default duplicates discarded by cold boot; no recovery acceptance credit')
    reader_options = (dict(mapping_policy='configured', mapping_policy_context=mapping_policy_context)
                      if args.mapping_policy == 'configured' else {})
    vm = LabSession(profile, out, report); state_reader = ReferenceState(vm, args.wan, args.lan, **reader_options); vm.save()
    current_wire, baseline, previous, spec, snapshot, watchdog, guard_dir, private = original_wire, None, None, None, None, None, None, None
    boot_launched = False
    log_capture = None
    lcp_capture = None
    peer_capture = None
    peer_sessions_capture = None
    readiness = None
    recovering=False;transition_phase=None

    def remaining(seconds):
        limit=recovery_deadline if recovering else deadline
        if limit is None:return seconds
        available=limit-time.monotonic()
        if available<=0:raise TimeoutError('outer cold/recovery deadline reached')
        return min(seconds,available)

    def notify(stage,identity):
        nonlocal transition_phase
        if transition is not None:transition(stage,row['cycle'],identity)
        transition_phase=stage

    def finish_log():
        nonlocal log_capture
        if log_capture is None: return
        result = log_capture.finish(); log_capture = None
        report['cycles'][-1]['logCapture'] = result; vm.save()
        vm.check('boot diagnostic log captured completely', result['complete'])

    def finish_lcp():
        nonlocal lcp_capture
        if lcp_capture is None: return
        result = lcp_capture.finish(); lcp_capture = None
        report['cycles'][-1]['lcpCapture'] = result; vm.save()
        vm.check('boot diagnostic LCP headers captured completely', result['complete'])

    def finish_peer():
        nonlocal peer_capture
        if peer_capture is None: return
        result = peer_capture.finish(); peer_capture = None
        report['cycles'][-1]['peerCapture'] = result; vm.save()
        vm.check('boot diagnostic peer process captured completely', result['complete'])

    def finish_peer_sessions():
        nonlocal peer_sessions_capture
        if peer_sessions_capture is None: return
        result = peer_sessions_capture.finish()
        pending = lambda value: value.get('stopped') is False or value.get('ownedChildCleaned') is False or value.get('pendingChildPid') is not None
        if pending(result): result = peer_sessions_capture.finish()  # One bounded retry; retain the handle if still pending.
        if not pending(result): peer_sessions_capture = None
        report['cycles'][-1]['peerSessionsCapture'] = result; vm.save()
        vm.check('boot diagnostic peer sessions captured completely', result['complete'])

    def wait_state(label, seconds=600, original=None):
        seconds=remaining(seconds)
        start, observations = time.monotonic(), []
        while time.monotonic()-start < seconds:
            prefix = label+'-'+str(len(observations))
            row = {'at': dt.datetime.now(dt.timezone.utc).isoformat()}
            try:
                value = state_reader.read(prefix)
                if original is not None: prove(original, value)
                row['ready'] = True; observations.append(row); save_json(out/(label+'-observations.json'), observations)
                return value
            except (ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                row.update(ready=False, reason=type(error).__name__+': '+str(error)); observations.append(row)
                save_json(out/(label+'-observations.json'), observations); time.sleep(5)
        raise RuntimeError('reference state not restored: '+str(observations[-1]))

    def wait_wans(label, old_boot, seconds=600):
        seconds=remaining(seconds)
        start, observations = time.monotonic(), []
        while time.monotonic()-start < seconds:
            prefix = label+'-'+str(len(observations)); row = {'at': dt.datetime.now(dt.timezone.utc).isoformat()}
            try:
                boot = state_reader.response(prefix+'-boot', 'cat /proc/sys/kernel/random/boot_id').strip()
                if boot == old_boot: raise ValueError('guest has not booted into a new kernel')
                info = json.loads(state_reader.response(prefix+'-info', 'ubus -t 10 call bm.pppoe info {}'))
                if not isinstance(info, dict) or info.get('read') is not True or info.get('complete') is not True:
                    raise ValueError('PPP inventory not fully read')
                sessions = []
                while len(sessions) < args.wan:
                    query = json.dumps(dict(offset=len(sessions), limit=500))
                    reply = json.loads(state_reader.response(prefix+'-sessions-'+str(len(sessions)), 'ubus -t 10 call bm.pppoe sessions '+shlex.quote(query)))
                    page, _ = PAGE(reply, 'sessions', len(sessions), 500, args.wan, True); sessions.extend(page)
                for session in sessions: selected_session(sessions, session['section'])
                row.update(ready=True, guestBootId=boot, wanCount=len(sessions)); observations.append(row)
                save_json(out/(label+'-observations.json'), observations); return boot
            except (ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                row.update(ready=False, reason=type(error).__name__+': '+str(error)); observations.append(row)
                save_json(out/(label+'-observations.json'), observations); time.sleep(5)
        raise RuntimeError('all WANs did not become ready before DHCP: '+str(observations[-1]))

    def dhcp(phase, source, label, descriptor):
        remaining(1)
        target = out/(label+'.json')
        argv = ['--profile', args.profile, '--phase', phase, '--input', str(source), '--output', str(target),
                '--clients', str(args.lan), '--maintenance']
        if phase == 'renew': argv += ['--input-sha256', fingerprint(source)]
        with (out/(label+'.stdout')).open('x') as output, contextlib.redirect_stdout(output):
            code = DHCP(argv, lock_descriptor=descriptor)
        result = json.loads(target.read_text())
        remaining(1)
        vm.check(label+' complete', code == 0 and result.get('complete') is True)
        return target, result

    def forwarding(label, ready=None):
        if ready is None: raise ValueError('cold traffic requires a current ready state')
        state_context(ready, context)
        ready_file=out/(label+'-ready-state.json');save_json(ready_file,ready,compact=True)
        ready_pin=dict(path=str(ready_file),sha256=fingerprint(ready_file))
        wire_pin=dict(path=str(current_wire),sha256=fingerprint(current_wire))
        seconds=remaining(120)
        directory = out/label; directory.mkdir()
        plan = plan_case('forwarding', profile, {**options, 'wire_clients': str(current_wire)}, directory/'raw.json')
        child = dict(label=label, complete=False, plan=plan); report['children'].append(child); vm.save()
        child['exit'] = (forward_executor or execute)(plan['argv'], directory/'stdout.log', directory/'stderr.log', min(plan['timeoutSeconds'],seconds) if deadline is not None else plan['timeoutSeconds'], 'maintenance', 'scale')
        raw = json.loads((directory/'raw.json').read_text()); child['rawSha256'] = fingerprint(directory/'raw.json')
        flows_complete = child['exit'] == 0 and raw.get('complete') is True
        vm.check(label+' all client TCP/UDP flows passed', flows_complete)
        flow_proof=forwarding_proof(raw,ready,wire_pin)
        remaining(1)
        after=state_reader.read(label+'-after-flows')
        proof=traffic_proof(ready,after,mapping_policy=context)
        remaining(1)
        def response_pin(suffix,command):
            name=label+suffix;body=state_reader.response(name,command)
            rows=[row for row in report['runs'] if row.get('label')==name]
            if len(rows)!=1 or rows[0].get('exit')!=0:
                raise ValueError('cold closing raw response missing/ambiguous')
            path=out/(rows[0]['file']+'.stdout')
            pin=dict(path=str(path),sha256=fingerprint(path))
            if pin['sha256']!=rows[0].get('stdoutSha256') or digest(body.encode())!=pin['sha256']:
                raise ValueError('cold closing raw response checksum differs')
            return body,pin
        saved,sticky_pin=response_pin('-sticky-after-flows','cat /etc/bm/state/wanbind-rig_clients.json')
        persisted=sticky_proof(json.loads(saved),after['inventory'])
        boot,boot_pin=response_pin('-closing-boot','cat /proc/sys/kernel/random/boot_id')
        remaining(1);verify_target_lock(profile,lock_fd)
        if boot.strip()!=after['snapshot']['boot'].strip():raise ValueError('cold traffic closing boot changed')
        if (fingerprint(ready_file)!=ready_pin['sha256'] or fingerprint(current_wire)!=wire_pin['sha256']
                or fingerprint(directory/'raw.json')!=child['rawSha256']):
            raise ValueError('cold ready traffic state/ACK/raw changed')
        after_file=out/(label+'-after-flows-state.json');after_hash=fingerprint(after_file)
        if json.loads(after_file.read_text())!=after or fingerprint(after_file)!=after_hash:
            raise ValueError('cold after-flow state artifact differs from checked state')
        child.update(complete=True,readyState=ready_pin,trafficProof=proof,forwardingProof=flow_proof,
                     stickyRaw=sticky_pin,stickyProof=persisted,bootRaw=boot_pin,
                     state=dict(path=str(after_file),sha256=after_hash))
        if args.mapping_policy=='configured':
            child.update(mappingPolicy=context,mappingPolicyWitness=after['mappingPolicyWitness'])
        vm.save()
        return after

    def stop_watchdog(row):
        nonlocal watchdog
        if watchdog is None: return
        (guard_dir/'disarm').touch(exist_ok=False)
        code = watchdog.wait(timeout=10)
        saved = json.loads((guard_dir/'watchdog.json').read_text())
        row.update(watchdogExited=True, watchdogFired=saved.get('fired'), watchdogResult=saved)
        watchdog = None
        vm.check('watchdog disarmed without intervention', code == 0 and saved.get('complete') is True
                 and saved.get('exitReason') == 'disarmed' and saved.get('fired') is False)

    if args.plan:
        report.update(planReady=True, state='planned; no VM contact', forwarding=planned,
                      backup='private stopped-image copy before each resume; source image never overwritten')
        vm.save(); print(json.dumps({'planReady': True})); return 0
    if lock_descriptor is not None: verify_target_lock(profile, lock_descriptor)
    with target_lock(profile) if lock_descriptor is None else contextlib.nullcontext(lock_descriptor) as lock_fd:
        try:
            vm.ownership(); board = vm.call('board', 'system', 'board')
            vm.check('pinned reference firmware', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                     and board['release']['target'] == 'x86/64' and board['release']['version'] == '25.12.5'
                     and board['release']['revision'] == 'r33051-f5dae5ece4')
            vm.run('clean-ucode-config', 'pending=$(uci changes) && test -z "$pending" && test "$(uci get bm_agent.main.native)" = 0')
            report['allocationPolicy'] = allocation_policy(vm.call('policy', 'bm.wanbind'),
                vm.call('manual-bindings', 'bm.wanbind', 'bindings', dict(source='manual', offset=0, limit=1)), args.lan)
            baseline = previous = wait_state('initial')
            if args.mapping_policy == 'configured':
                context=state_context(previous,mapping_policy_context)
                if context['mode']!='configured':raise ValueError('cold initial policy witness unread')
                state_reader.mapping_policy_context=context
                report.update(mappingPolicy=context,mappingPolicyWitness=previous['mappingPolicyWitness'])
            kernel_proof(previous['snapshot'], previous['snapshot'], previous['inventory'], previous['inventory'], require_recreated=False)
            private = vm.root/'recovery'/('cold-'+vm.stamp); private.mkdir(parents=True, mode=0o700)
            report['privateRecovery'] = str(private); vm.save()
            previous=forwarding('forwarding-before',previous)
            baseline=previous
            report['initialState']=report['children'][-1]['state']
            if args.mapping_policy=='configured':report['mappingPolicyWitness']=previous['mappingPolicyWitness']
            for cycle in range(1, args.cycles+1):
                label = 'cycle-'+str(cycle); row = dict(cycle=cycle, complete=False, poweredOff=False, newQemu=False)
                report['cycles'].append(row); vm.save()
                snapshot, captured = dhcp('capture', current_wire, label+'-dhcp-before', lock_fd)
                spec = capture(vm.root); descriptor = private/(label+'-descriptor.json')
                notify('pinned',spec)
                save_json(descriptor, dict(schema=1, phase='capture', complete=True, descriptor=spec))
                row['descriptor'] = dict(path=str(descriptor), sha256=fingerprint(descriptor), pid=spec['pid'], startTime=spec['startTime'])
                # Persist is periodic. Observe its real file; never write the
                # module's state to make the boot assertion pass.
                until = time.monotonic()+120
                while True:
                    saved = json.loads(state_reader.response(label+'-sticky', 'cat /etc/bm/state/wanbind-rig_clients.json'))
                    try:
                        row['stickyBefore'] = sticky_proof(saved, previous['inventory']); break
                    except ValueError:
                        if time.monotonic() >= until: raise
                        time.sleep(5)
                vm.remote = '/tmp/bm-rig-transition-'+vm.stamp+str(cycle)
                vm.run(label+'-prepare', 'umask 077; mkdir '+vm.remote+' && tar -C /etc -cf '+vm.remote+'/backup.tar config bm')
                backup = subprocess.run(vm.ssh+['cat '+vm.remote+'/backup.tar'], check=True, capture_output=True, timeout=60).stdout
                config_backup = private/(label+'-config-state.tar')
                with config_backup.open('xb') as stream: os.fchmod(stream.fileno(), 0o600); stream.write(backup)
                row['configBackup'] = dict(path=str(config_backup), sha256=digest(backup))
                vm.check('config/state backup checksum', vm.read(label+'-backup-hash', 'sha256sum '+vm.remote+'/backup.tar').decode().split()[0] == digest(backup))
                vm.upload('config.sha256', previous['snapshot']['config'].encode())
                vm.upload('poweroff.sh', poweroff_script(vm.remote, previous['snapshot']['boot'].strip(), digest(previous['snapshot']['config'].encode())).encode())
                vm.console('sh '+vm.remote+'/poweroff.sh verify', label+'-verify')
                guard_dir = private/(label+'-guard'); guard_dir.mkdir(mode=0o700)
                controller_start = process_identity({'path': str(os.getpid()), 'stat': pathlib.Path('/proc/self/stat').read_text()})[1]
                with (guard_dir/'process.log').open('xb') as log:
                    watchdog = subprocess.Popen([sys.executable, str(RIG/'vm-resume-watchdog.py'), '--profile', args.profile,
                        '--descriptor', str(descriptor), '--descriptor-sha256', fingerprint(descriptor), '--directory', str(guard_dir),
                        '--controller-pid', str(os.getpid()), '--controller-start', str(controller_start)],
                        stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                armed_until = time.monotonic()+10
                while not (guard_dir/'watchdog.json').exists() and watchdog.poll() is None and time.monotonic() < armed_until: time.sleep(.2)
                vm.check('independent resume watchdog armed', watchdog.poll() is None and (guard_dir/'watchdog.json').exists()
                         and json.loads((guard_dir/'watchdog.json').read_text()).get('armed') is True)
                if args.capture_peer:
                    peer_capture = PeerProcessCapture(out/(label+'-peer.jsonl'), vm.root/'work', seconds=1800)
                    peer_capture.start()
                if args.capture_peer_sessions:
                    peer_sessions_capture = PeerSessionCapture(out/(label+'-peer-sessions.jsonl'), vm.root/'work', seconds=1800)
                    peer_sessions_capture.start()
                if args.capture_lcp:
                    lcp_capture = LCPCapture(out/(label+'-lcp.jsonl'), previous['inventory']['sessions'], seconds=1800, sections=lcp_sections)
                    lcp_capture.start()
                if report['transitionReadinessRequested']:
                    readiness = TransitionReadiness(vm,label)
                    row['transitionReadiness'] = readiness.report
                    readiness.pin_baseline(previous['inventory'])
                start = clock_snapshot(); boot_launched = True
                notify('poweroff-intent',spec)
                vm.console('((sleep 2; sh '+vm.remote+'/poweroff.sh poweroff) >'+vm.remote+'/poweroff.log 2>&1 </dev/null &)', label+'-poweroff')
                until = time.monotonic()+remaining(180)
                while pathlib.Path('/proc/'+str(spec['pid'])).exists():
                    try:
                        raw = pathlib.Path('/proc/'+str(spec['pid'])+'/stat').read_text()
                    except FileNotFoundError:
                        break
                    if process_identity({'path': str(spec['pid']), 'stat': raw})[1] != spec['startTime']:
                        raise ValueError('QEMU PID reused before shutdown proof')
                    if time.monotonic() >= until: raise RuntimeError('graceful poweroff did not stop QEMU; no hard kill attempted')
                    time.sleep(1)
                row['poweredOff'] = True; row['shutdownClock'] = clock_interval(start); vm.save()
                row['backup'] = backup_stopped_image(spec, private/(label+'-stopped.img')); vm.save()
                notify('stopped',spec);remaining(1);notify('resume-intent',spec)
                start = clock_snapshot(); row['resume'] = resume(spec)
                row['newQemu'] = row['resume'].get('launched') is True and (row['resume']['process']['pid'], row['resume']['process']['startTime']) != (spec['pid'], spec['startTime'])
                vm.check('new QEMU instance', row['newQemu'])
                if transition is not None:notify('resumed',capture(vm.root))
                row['guestBootId'] = wait_wans(label+'-wans', previous['snapshot']['boot'].strip())
                row['wanReadyClock'] = clock_interval(start)
                stop_watchdog(row)
                if capture_logs:
                    log_capture = GuestLog(vm.ssh, out, label)
                    binding_snapshot = binding_snapshot_before_dhcp(vm, label, enabled=args.capture_log)
                    if binding_snapshot is not None:
                        row['bindingBeforeDhcp'] = binding_snapshot
                    vm.save()
                current_wire, renewed = dhcp('renew', snapshot, label+'-dhcp-after', lock_fd)
                row['dhcpRenewed'] = renewed['renewed']; row['wireProof'] = dict(path=str(current_wire), sha256=fingerprint(current_wire))
                after = wait_state(label+'-restored', original=previous)
                row['proof'] = prove(previous, after); row['workloadReadyClock'] = clock_interval(start)
                vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(row['guestBootId']), label+'-console')
                if readiness is not None:
                    after = readiness.wait(lambda reads,prefix: ReferenceState(reads,args.wan,args.lan,compact=True,
                        **(dict(mapping_policy='configured',mapping_policy_context=context) if args.mapping_policy=='configured' else {})).read(prefix),
                        lambda value: prove(previous,value),initial=after)
                    row['proof'] = prove(previous,after)
                    row['peerDependencyReadyClock'] = clock_interval(start)
                    row['peerDependencyDelaySeconds'] = readiness.report['elapsedSeconds']
                after=forwarding('forwarding-'+label,after)
                row['proof']=prove(previous,after)
                if capture_logs:
                    vm.read(label+'-sticky-after', 'cat /etc/bm/state/wanbind-rig_clients.json')
                    finish_log()
                finish_lcp()
                finish_peer_sessions()
                finish_peer()
                if readiness is not None:
                    readiness.close(); readiness = None
                final_state=out/(label+'-final-state.json');save_json(final_state,after,compact=True)
                row['finalState']=dict(path=str(final_state),sha256=fingerprint(final_state))
                row['complete'] = True; previous = after; vm.save()
            report['baselineReady' if prior_failure else 'restored'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__+': '+str(error)
            vm.save();failure_log(vm,report)
            if log_capture is not None:
                report['cycles'][-1]['stickyAtFailure'] = log_capture.sticky(vm, label+'-sticky-at-failure')
        finally:
            recovering=True
            try:
                with log_capture.recovery(vm, label) if log_capture is not None else contextlib.nullcontext():
                    if report.get('error') and boot_launched and spec is not None:
                        try:
                            # Never kill an existing QEMU or overwrite an image. The
                            # independent descriptor also remains available to users.
                            remaining(1)
                            running=qemu_process(vm.root) if (vm.root/'work/qemu.pid').exists() else None
                            if running is None and transition is not None:
                                if transition_phase not in ('poweroff-intent','stopped','resume-intent'):
                                    raise ValueError('unplanned stopped VM has no cold resume intent; recovery pending')
                                if transition_phase=='poweroff-intent':notify('stopped',spec)
                                if transition_phase=='stopped':notify('resume-intent',spec)
                            report['recoveryResume'] = resume(spec)
                            if report['recoveryResume'].get('launched') and transition is not None:notify('resumed',capture(vm.root))
                            if snapshot is not None:
                                if report['recoveryResume'].get('launched'):
                                    boot = wait_wans('recovery-boot-wans', previous['snapshot']['boot'].strip())
                                else:
                                    boot = state_reader.response('recovery-boot', 'cat /proc/sys/kernel/random/boot_id').strip()
                                if boot != previous['snapshot']['boot'].strip():
                                    wait_wans('recovery-wans', previous['snapshot']['boot'].strip())
                                    current_wire, _ = dhcp('renew', snapshot, 'recovery-dhcp', lock_fd)
                                    previous = wait_state('recovery-state', original=previous)
                                else:
                                    previous = wait_state('recovery-state')
                            if readiness is not None:
                                recovered_ready = TransitionReadiness(vm,'recovery',previous=readiness)
                                report['recoveryReadiness'] = recovered_ready.report
                                try:
                                    previous = recovered_ready.wait(
                                        lambda reads,prefix: ReferenceState(reads,args.wan,args.lan,compact=True,
                                            **(dict(mapping_policy='configured',mapping_policy_context=context) if args.mapping_policy=='configured' else {})).read(prefix),
                                        lambda value: (kernel_transition(previous,value,context,cross_outage=False)
                                            if args.mapping_policy=='configured' else kernel_proof(previous['snapshot'],value['snapshot'],previous['inventory'],
                                            value['inventory'],require_recreated=False,allow_remap=False)),initial=previous)
                                finally: recovered_ready.close()
                            previous=forwarding('forwarding-recovered',previous)
                            report['recoveryProof']=prove(baseline,previous)
                            recovery_state=out/'recovery-final-state.json';save_json(recovery_state,previous)
                            report['recoveryState']=dict(path=str(recovery_state),sha256=fingerprint(recovery_state))
                            report['recoveryWireProof']=dict(path=str(current_wire),sha256=fingerprint(current_wire))
                            report['baselineReady' if prior_failure else 'restored'] = True
                        except (Exception, KeyboardInterrupt) as error:
                            report['recoveryError'] = type(error).__name__+': '+str(error)
                    try:
                        if watchdog is not None:
                            running = qemu_process(vm.root) if (vm.root/'work/qemu.pid').exists() else None
                            if running is not None:
                                stop_watchdog(report['cycles'][-1])
                            else:
                                # A failed controller must leave its independent
                                # resume guard alive when the VM is still stopped.
                                report['watchdogRecoveryPending'] = str(guard_dir/'watchdog.json')
                    except (Exception, KeyboardInterrupt) as error:
                        report['watchdogError'] = type(error).__name__+': '+str(error)
                    try:
                        report['inputsUnchanged'] = (report['toolHashes'] == source_hashes() and report['profileSha256'] == fingerprint(args.profile)
                                                    and report['wireSha256'] == fingerprint(original_wire)
                                                    and (prior_failure is None or fingerprint(prior_failure['path']) == prior_failure['sha256']))
                    except Exception as error: report['provenanceError'] = str(error)
            except (Exception, KeyboardInterrupt) as error:
                capture_error(report, error)
            finally:
                if readiness is not None:
                    try: readiness.close()
                    except (Exception,KeyboardInterrupt) as error:
                        report['readinessCleanupError'] = type(error).__name__+': '+str(error)
                        if not report.get('error'): report['error'] = report['readinessCleanupError']
                try:
                    finish_log()
                except (Exception, KeyboardInterrupt) as error:
                    capture_error(report, error)
                finally:
                    try:
                        finish_lcp()
                    except (Exception, KeyboardInterrupt) as error:
                        capture_error(report, error, kind='lcp')
                    finally:
                        try:
                            finish_peer_sessions()
                        except (Exception, KeyboardInterrupt) as error:
                            capture_error(report, error, kind='peerSessions')
                        finally:
                            try:
                                finish_peer()
                            except (Exception, KeyboardInterrupt) as error:
                                capture_error(report, error, kind='peer')
            report['complete'] = (baseline_completed if prior_failure else completed)(report)
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat(); vm.save()
    print(json.dumps({key: report.get(key) for key in ['complete', 'restored', 'error', 'recoveryError', 'watchdogError']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
