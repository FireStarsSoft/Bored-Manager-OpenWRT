#!/usr/bin/env python3
"""Disconnect/reconnect one reference PPP WAN, then prove ucode recovery.

Only bm-scale-s500 :2222, one rig500 pool and rig_clients LAN are supported.
This is not an all-WAN outage, cold boot, network restart or endurance claim.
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
import time

from lab_session import LabSession, digest
from activity_metrics import PassCheckpoints
from elapsed_clock import clock_name, snapshot as clock_snapshot, interval as clock_interval
from reconnect_proof import acknowledged, kernel_proof, mappings, recovery_script, selected_session
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute, fingerprint, save_json, source_hashes, target_lock, verify_target_lock

SNAPSHOTS = dict(runpy.run_path(str(RIG/'luci-stats-vm.py'))['SNAPSHOTS'])
SNAPSHOTS['module'] = r'find /usr/share/bm /usr/share/ucode/bm /www/bm -type f -exec sha256sum {} \; | sort'
SNAPSHOTS['luci'] = 'sha256sum /usr/share/rpcd/ucode/luci'
PAGE = runpy.run_path(str(RIG/'transport-vm.py'))['validate_page']
STABLE_KEYS = ['boot', 'config', 'packages', 'firmware', 'module', 'luci', 'nft', 'publishers', 'pids']


def ready_inventory(vm, label, wan, lan, baseline=None):
    """Wait for infos and the full inventory together within the existing budget.

    Only known recovery states are retryable. Save the unmodified inventory
    before classification, and never let pending status hide a changed binding.
    """
    # scale_state loads network-window, which loads this module for its proofs.
    from scale_state import PendingWorkload, ready_reference_inventory
    end, index = time.monotonic()+180, 0

    def response(name, obj, method, body):
        remaining = end-time.monotonic()
        if remaining <= 0:
            raise RuntimeError('workload did not become fully read/bound within 180 seconds')
        reply = vm.run(name, 'ubus -t 10 call '+obj+' '+method+' '+shlex.quote(json.dumps(body)),
                       timeout=min(20, remaining), expected=None)
        if reply.returncode != 0 or reply.stderr or not reply.stdout.strip():
            raise PendingWorkload('unread response: '+name)
        return json.loads(reply.stdout)

    while time.monotonic() < end:
        attempt = label+'-'+str(index)
        try:
            values = [response(attempt+'-'+obj, obj, 'info', {})
                      for obj in ['bm.agent', 'bm.pppoe', 'bm.wanbind']]
            if not all(isinstance(value, dict) for value in values):
                raise PendingWorkload('info reply is not an object')
            agent, ppp, binder = values
            instances = binder.get('instances')
            if not isinstance(instances, list) or len(instances) != 1 or not isinstance(instances[0], dict):
                raise PendingWorkload('one reference instance must be readable')
            instance = instances[0]
            if not (isinstance(agent.get('interfaces'), dict) and agent['interfaces'].get('complete') is True
                    and ppp.get('read') is True and ppp.get('complete') is True
                    and binder.get('read') is True and binder.get('complete') is True
                    and instance.get('id') == 'rig_clients' and type(instance.get('bound')) is int
                    and instance['bound'] == lan and type(instance.get('waiting')) is int and instance['waiting'] == 0):
                raise PendingWorkload('reference workload not fully read/bound')
            fast = agent.get('native', {})
            vm.check(label+' compatible ucode without guard', agent.get('backend') == 'ucode'
                     and isinstance(fast, dict) and fast.get('rulesSafe') is True and fast.get('compatible') is True
                     and fast.get('autoQualified') is False and isinstance(agent.get('guard'), dict)
                     and agent['guard'].get('armed') is False)
            inventory = {}
            for obj, field, count, extra in [('bm.pppoe', 'sessions', wan, {}),
                    ('bm.wanbind', 'assignments', lan, {'instance': 'rig_clients'})]:
                rows = []
                while len(rows) < count:
                    reply = response(attempt+'-'+field+'-'+str(len(rows)), obj, field,
                                     {**extra, 'offset': len(rows), 'limit': 500})
                    if not isinstance(reply, dict):
                        raise ValueError('page is not an object: '+field)
                    chunk, _ = PAGE(reply, field, len(rows), 500, count, field == 'sessions')
                    rows.extend(chunk)
                inventory[field] = rows
            save_json(vm.out/(attempt+'-inventory.json'), inventory)
            pending = None
            try:
                ready_reference_inventory(inventory)
            except PendingWorkload as error:
                pending = error
            if baseline is not None:
                # The shared validator has checked every row, including pending
                # rows. These identity tuples do not project recovery statuses.
                identities = sorted((row['ip'], row['mac'], row['wan'], row['table'])
                                    for row in inventory['assignments'])
                if identities != mappings(baseline):
                    raise ValueError('client identities/WANs/tables changed')
            if pending is not None:
                raise pending
            mappings(inventory)
            if time.monotonic() >= end:
                break
            vm.check(label+' workload complete', len(inventory['sessions']) == wan
                     and len(inventory['assignments']) == lan
                     and all(row['status'] == 'up' for row in inventory['sessions']))
            save_json(vm.out/(label+'-inventory.json'), inventory)
            return inventory
        except PendingWorkload:
            pass
        index += 1
        remaining = end-time.monotonic()
        if remaining > 0:
            time.sleep(min(2, remaining))
    raise RuntimeError('workload did not become fully read/bound within 180 seconds')


def completed(report):
    cycles = report.get('cycles', [])
    return (type(report.get('requestedCycles')) is int and 1 <= report['requestedCycles'] <= 3
            and report.get('restored') is True and report.get('inputsUnchanged') is True
            and not any(report.get(key) for key in ['error', 'recoveryError', 'provenanceError'])
            and len(cycles) == report.get('requestedCycles')
            and all(row.get('downObserved') is True and row.get('complete') is True
                    and row.get('watchdogExited') is True for row in cycles)
            and len(report.get('children', [])) == len(cycles)+1
            and all(row.get('complete') is True for row in report['children']))


@contextlib.contextmanager
def notification_leg(vm, observer, label):
    """Optional leased extra subscriber; an observer failure never skips recovery."""
    if observer is None:
        yield
        return
    primary = None
    try:
        observer.arm(vm, label)
        yield
    except (Exception, KeyboardInterrupt) as error:
        primary = error
        raise
    finally:
        try:
            result = observer.finish(vm, label)
            if not isinstance(result, dict) or result.get('complete') is not True:
                raise ValueError('notify diagnostic capture incomplete')
        except (Exception, KeyboardInterrupt) as error:
            if primary is None:
                raise
            primary.add_note('notify diagnostic cleanup: '+str(error))


def main(argv=None, *, lock_descriptor=None, notify_observer=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'out', 'wire-clients', 'section']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--wan', type=int, required=True)
    parser.add_argument('--lan', type=int, required=True)
    parser.add_argument('--cycles', type=int, default=3)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args(argv)
    if notify_observer is not None:
        from notify_measurement import NotifyCapture
        from notify_receiver_window import ReceiverCapture
        if type(notify_observer) not in (NotifyCapture, ReceiverCapture) or lock_descriptor is None or args.cycles != 1 or args.plan:
            parser.error('notify diagnostic requires exact same-process leased collector and one live cycle')
    receiver_capture = notify_observer is not None and type(notify_observer) is ReceiverCapture
    if not args.maintenance or (not args.plan and os.geteuid() != 0): parser.error('root and lab --maintenance required; offline --plan needs no root')
    profile = load_profile(args.profile)
    if notify_observer is not None and (notify_observer.profile != profile or notify_observer.lease != lock_descriptor):
        parser.error('notify collector must keep the exact same profile and lease')
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if not 1 <= args.cycles <= 3 or not 1 <= args.wan <= 500 or not 1 <= args.lan <= 1000:
        parser.error('cycles 1..3, WAN 1..500, LAN client IPs 1..1000')
    recovery_script('/tmp/bm-rig-transition-1', '11111111-2222-3333-4444-555555555555', '0'*64, args.section)
    out, wire = pathlib.Path(args.out).resolve(), pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not wire.is_file(): parser.error('external evidence path and real DHCP evidence required')
    options = {**vars(args), 'wire_clients': str(wire)}
    transport = plan_case('forwarding', profile, options, out/'unused.json')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {'schema': 1, 'case': 'one-ppp-wan-reconnect', 'complete': False, 'qualified': False,
              'target': profile['name'], 'ssh': '127.0.0.1:2222', 'backend': 'ucode',
              'section': args.section, 'requestedCycles': args.cycles,
              'requestedLoad': {'wan': args.wan, 'lan': args.lan}, 'cycles': [], 'children': [],
              'elapsedClock': clock_name(),
              'startedAt': dt.datetime.now(dt.timezone.utc).isoformat(),
              'toolHashes': source_hashes(), 'profileSha256': fingerprint(args.profile),
              'wireSha256': fingerprint(wire), 'restored': False,
              'qualification': 'one WAN and reference topology only; not all-WAN outage, cold boot, network restart or 24h'}
    vm = LabSession(profile, out, report); vm.save()
    if receiver_capture: notify_observer.bind(vm)
    checkpoints = PassCheckpoints()
    armed, prepared, current_cycle = False, False, None
    previous_state, previous_inventory = None, None

    def snapshot(label):
        values = {}
        for key, command in SNAPSHOTS.items():
            value = vm.run(label+'-'+key, command)
            vm.check(label+' readable '+key, not value.stderr and bool(value.stdout.strip()))
            values[key] = value.stdout.decode()
        save_json(out/(label+'-snapshot.json'), values)
        return values

    def stable(label):
        nonlocal previous_state, previous_inventory
        end, attempt = time.monotonic()+120, 0
        while time.monotonic() < end:
            status = vm.call(label+'-netifd-'+str(attempt), 'network.interface.'+args.section, 'status')
            if status.get('up') is True: break
            attempt += 1; time.sleep(2)
        else: raise RuntimeError('selected WAN did not reconnect in netifd within 120 seconds')
        state_inventory = ready_inventory(vm, label, args.wan, args.lan, report['beforeInventory'])
        state = snapshot(label)
        for key in STABLE_KEYS: vm.check(label+' preserves '+key, state[key] == report['before'][key])
        vm.check(label+' stable client identities/WANs/tables', mappings(state_inventory) == mappings(report['beforeInventory']))
        proof = kernel_proof(previous_state or report['before'], state,
                             previous_inventory or report['beforeInventory'], state_inventory, args.section)
        save_json(out/(label+'-kernel-proof.json'), proof)
        previous_state, previous_inventory = state, state_inventory
        return proof

    def forwarding(label):
        checkpoints.capture(vm, label+'-before')
        directory = out/label; directory.mkdir()
        plan = plan_case('forwarding', profile, options, directory/'raw.json')
        child = {'label': label, 'plan': plan, 'complete': False}; report['children'].append(child); vm.save()
        child['exit'] = (notify_observer.forwarding(plan['argv'], directory/'stdout.log', directory/'stderr.log', plan['timeoutSeconds'], label)
                         if receiver_capture else execute(plan['argv'], directory/'stdout.log', directory/'stderr.log', plan['timeoutSeconds'], 'maintenance', 'scale'))
        if receiver_capture: read_file = __import__('host_underlay').read_file; read_file(directory/'raw.json',8*1024**2)
        raw = json.loads((directory/'raw.json').read_text())
        child['rawSha256'] = fingerprint(directory/'raw.json')
        child['complete'] = child['exit'] == 0 and raw.get('complete') is True
        checkpoints.capture(vm, label+'-after')
        vm.check(label+' all TCP/UDP and peer kernel passed', child['complete'])

    def disarm():
        nonlocal armed
        vm.run('disarm-'+str(current_cycle), 'touch '+vm.remote+'/disarm-'+str(current_cycle)); time.sleep(3)
        pid = vm.read('watchdog-pid-'+str(current_cycle), 'cat '+vm.remote+'/watchdog-'+str(current_cycle)+'.pid').decode().strip()
        vm.check('watchdog PID numeric', pid.isdigit())
        vm.run('watchdog-exited-'+str(current_cycle), 'test ! -d /proc/'+pid)
        report['cycles'][-1]['watchdogExited'] = True
        armed = False

    if args.plan:
        report.update(planReady=True, state='planned; no VM contact', forwarding=transport)
        vm.save(); print(json.dumps({'planReady': True})); return 0
    if lock_descriptor is not None: verify_target_lock(profile, lock_descriptor)
    primary_error = None
    with target_lock(profile) if lock_descriptor is None else contextlib.nullcontext():
        try:
            vm.ownership()
            board = vm.call('board', 'system', 'board')
            vm.check('reference firmware', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                     and board['release']['target'] == 'x86/64' and board['release']['version'] == '25.12.5'
                     and board['release']['revision'] == 'r33051-f5dae5ece4')
            vm.run('no-pending-config', 'pending=$(uci changes) && test -z "$pending" && test "$(uci get bm_agent.main.native)" = 0')
            initial_inventory = ready_inventory(vm, 'initial', args.wan, args.lan)
            checkpoints.capture(vm, 'initial-passes')
            report['before'] = snapshot('before'); report['beforeInventory'] = initial_inventory
            save_json(out/'before-inventory.json', initial_inventory)
            selected_session(report['beforeInventory']['sessions'], args.section)
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(report['before']['boot'].strip()), 'preflight')
            vm.run('prepare', 'umask 077; mkdir '+vm.remote+' && tar -C /etc -cf '+vm.remote+'/config-backup.tar config')
            # Configuration can contain credentials; keep its bytes only in
            # the private Linux backup, never in the evidence stdout files.
            backup = subprocess.run(vm.ssh+['cat '+vm.remote+'/config-backup.tar'], input=b'',
                                    check=True, capture_output=True, timeout=40).stdout
            private = vm.root/'recovery'/vm.stamp; private.mkdir(parents=True, mode=0o700)
            (private/'config-backup.tar').write_bytes(backup); os.chmod(private/'config-backup.tar', 0o600)
            report['privateBackup'] = {'path': str(private/'config-backup.tar'), 'sha256': digest(backup)}
            vm.check('private backup checksum matches guest', vm.read('backup-hash', 'sha256sum '+vm.remote+'/config-backup.tar').decode().split()[0] == digest(backup))
            config = report['before']['config'].encode(); vm.upload('config.sha256', config)
            script = recovery_script(vm.remote, report['before']['boot'].strip(), digest(config), args.section)
            vm.upload('up-body.sh', script.encode())
            vm.upload('up.sh', ('#!/bin/sh\nsh '+vm.remote+'/up-body.sh 9>'+vm.remote+'/up.lock\n').encode())
            vm.run('syntax', 'sh -n '+vm.remote+'/up-body.sh'); prepared = True
            forwarding('forwarding-before')
            for cycle in range(1, args.cycles+1):
                current_cycle = cycle
                row = {'cycle': cycle, 'downObserved': False, 'complete': False, 'watchdogExited': False}
                report['cycles'].append(row); vm.save()
                script = f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog-{cycle}.pid
i=0
while [ "$i" -lt 150 ]; do
[ ! -f {vm.remote}/disarm-{cycle} ] || exit 0
sleep 2
i=$((i+1))
done
sh {vm.remote}/up.sh
'''
                vm.upload('watchdog-'+str(cycle)+'.sh', script.encode())
                vm.run('arm-'+str(cycle), 'sh '+vm.remote+'/watchdog-'+str(cycle)+'.sh >'+vm.remote+'/watchdog-'+str(cycle)+'.log 2>&1 </dev/null &')
                armed = True; time.sleep(1)
                vm.run('watchdog-alive-'+str(cycle), 'kill -0 $(cat '+vm.remote+'/watchdog-'+str(cycle)+'.pid)')
                with notification_leg(vm, notify_observer, 'notify-cycle-'+str(cycle)):
                    start = clock_snapshot()
                    checkpoints.capture(vm, 'cycle-'+str(cycle)+'-down-before')
                    if notify_observer is not None: notify_observer.before_mutation(vm, 'notify-cycle-'+str(cycle))
                    if receiver_capture: notify_observer.boundary(vm, 'down-before')
                    reply = vm.call('down-'+str(cycle), 'bm.pppoe', 'action', {'id': 'rig500', 'sections': [args.section], 'action': 'down'})
                    if receiver_capture: notify_observer.boundary(vm, 'down-after')
                    acknowledged(reply, 'down', args.section)
                    end, attempt = time.monotonic()+30, 0
                    while time.monotonic() < end:
                        status = vm.call(f'down-state-{cycle}-{attempt}', 'network.interface.'+args.section, 'status')
                        if status.get('up') is False:
                            row['downObserved'] = True; row['downClock'] = clock_interval(start)
                            row['downObservedSeconds'] = row['downClock']['elapsedSeconds']; break
                        attempt += 1; time.sleep(1)
                    vm.check('cycle '+str(cycle)+' actual down observed', row['downObserved'])
                    vm.call('down-binding-'+str(cycle), 'bm.wanbind', 'info')
                    if receiver_capture: notify_observer.boundary(vm, 'up-before')
                    reply = vm.call('up-'+str(cycle), 'bm.pppoe', 'action', {'id': 'rig500', 'sections': [args.section], 'action': 'up'})
                    if receiver_capture: notify_observer.boundary(vm, 'up-after')
                    acknowledged(reply, 'up', args.section)
                row['kernelProof'] = stable('cycle-'+str(cycle))
                row['recoveryClock'] = clock_interval(start)
                row['recoveredSeconds'] = row['recoveryClock']['elapsedSeconds']
                checkpoints.capture(vm, 'cycle-'+str(cycle)+'-recovered', recovery=True)
                disarm()
                forwarding('forwarding-cycle-'+str(cycle))
                row['complete'] = True; vm.save()
            report['restored'] = True
        except (Exception, KeyboardInterrupt) as error:
            primary_error = error
            report['error'] = type(error).__name__+': '+str(error)
        finally:
            if prepared and report.get('error'):
                try:
                    vm.console('sh '+vm.remote+'/up.sh', 'recover-selected-wan')
                    stable('recovered')
                    if armed: disarm()
                    forwarding('forwarding-recovered'); report['restored'] = True
                except (Exception, KeyboardInterrupt) as error:
                    report['recoveryError'] = type(error).__name__+': '+str(error)
            try:
                report['inputsUnchanged'] = (report['toolHashes'] == source_hashes()
                    and report['profileSha256'] == fingerprint(args.profile) and report['wireSha256'] == fingerprint(wire))
            except Exception as error: report['provenanceError'] = str(error)
            report['complete'] = completed(report)
            # Keep functional recovery and pass-budget evidence separate. A
            # restored WAN does not erase a slow/error pass in this interval.
            report['functionalRecoveryComplete'] = report['complete']
            report['complete'] = report['complete'] and not checkpoints.problems
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
            try: vm.save()
            except (Exception, KeyboardInterrupt) as error:
                report.update(complete=False, publicationError=type(error).__name__+': '+str(error))
                if primary_error is not None:
                    primary_error.add_note('reconnect final publication: '+str(error))
                    raise primary_error from error
                raise
    print(json.dumps({key: report.get(key) for key in ['complete', 'restored', 'error', 'recoveryError']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
