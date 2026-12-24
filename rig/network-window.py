#!/usr/bin/env python3
"""Restart networking on bm-scale-s500 :2222 without editing its firmware.

Only the reference rig500 pool and rig_clients LAN are supported. RPC recovery
is independently checked against the kernel; this is not a cold-boot test.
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

from daemon_recovery import identities as daemon_identities
from elapsed_clock import clock_name, snapshot as clock_snapshot, interval as clock_interval
from lab_session import LabSession, digest
from network_recovery import allocation_policy, kernel_proof, netifd_restarted, network_script, platform_identities, reference_inventory
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute, fingerprint, save_json, source_hashes, target_lock, verify_target_lock

REFERENCE = runpy.run_path(str(RIG/'reconnect-window.py'))
SNAPSHOTS = dict(REFERENCE['SNAPSHOTS'])
SNAPSHOTS['links'] = 'ip -o link show'
SNAPSHOTS['vlans'] = 'cat /proc/net/vlan/config'
SNAPSHOTS['networkInit'] = 'sha256sum /etc/init.d/network'
PAGE = REFERENCE['PAGE']
STABLE_KEYS = ['boot', 'config', 'packages', 'firmware', 'module', 'luci', 'networkInit', 'nft', 'publishers']


def completed(report):
    cycles = report.get('cycles', [])
    load = report.get('requestedLoad', {})
    return (type(report.get('requestedCycles')) is int and 1 <= report['requestedCycles'] <= 3
            and type(load.get('wan')) is int and 1 <= load['wan'] <= 500
            and type(load.get('lan')) is int and 1 <= load['lan'] <= 1000
            and len(cycles) == report['requestedCycles'] and report.get('restored') is True
            and report.get('inputsUnchanged') is True
            and not any(report.get(k) for k in ['error', 'recoveryError', 'provenanceError'])
            and all(row.get('complete') is True and row.get('watchdogExited') is True
                    and row.get('watchdogFired') is False and type(row.get('restartExit')) is int and row['restartExit'] == 0
                    and row.get('kernelProof', {}).get('wanCount') == report.get('requestedLoad', {}).get('wan')
                    and row.get('kernelProof', {}).get('lanCount') == report.get('requestedLoad', {}).get('lan')
                    and row.get('kernelProof', {}).get('recreatedPppLinks') == report.get('requestedLoad', {}).get('wan')
                    and set(row.get('platformProof', {})) == {'netifd', 'ubusd'} for row in cycles)
            and [row.get('label') for row in report.get('children', [])] ==
                ['forwarding-before']+['forwarding-cycle-'+str(i) for i in range(1, len(cycles)+1)]
            and all(row.get('complete') is True for row in report['children']))


def main(argv=None, *, lock_descriptor=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'out', 'wire-clients']: parser.add_argument('--'+name, required=True)
    for name in ['wan', 'lan']: parser.add_argument('--'+name, type=int, required=True)
    parser.add_argument('--cycles', type=int, default=3)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args(argv)
    if not args.maintenance or (not args.plan and os.geteuid() != 0): parser.error('root and --maintenance required; --plan is offline')
    profile = load_profile(args.profile)
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if not 1 <= args.cycles <= 3 or not 1 <= args.wan <= 500 or not 1 <= args.lan <= 1000:
        parser.error('cycles 1..3, WAN 1..500, LAN client IPs 1..1000')
    out, wire = pathlib.Path(args.out).resolve(), pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not wire.is_file(): parser.error('external evidence and real DHCP proof required')
    options = {**vars(args), 'wire_clients': str(wire)}
    plan = plan_case('forwarding', profile, options, out/'unused.json')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = dict(schema=1, case='network-restarts', complete=False, qualified=False,
                  target=profile['name'], ssh='127.0.0.1:2222', backend='ucode', elapsedClock=clock_name(),
                  requestedCycles=args.cycles, requestedLoad={'wan': args.wan, 'lan': args.lan},
                  cycles=[], children=[], restored=False, toolHashes=source_hashes(),
                  profileSha256=fingerprint(args.profile), wireSha256=fingerprint(wire),
                  startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                  qualification='one reference topology; not cold boot, throughput or 24-hour endurance')
    vm = LabSession(profile, out, report); vm.save()
    prepared, armed, current, launched = False, False, None, False
    previous_state, previous_inventory = None, None

    def processes(label, platform=True):
        file = 'network-processes.uc' if platform else 'daemon-processes.uc'
        raw = vm.run(label+'-processes', 'ucode -', (RIG/file).read_bytes(), timeout=30, expected=None)
        if raw.returncode != 0: raise ValueError('process reader unavailable')
        rows = json.loads(raw.stdout)
        (platform_identities if platform else daemon_identities)(rows)
        save_json(out/(label+'-processes.json'), rows)
        return rows

    def snapshot(label):
        values = {}
        for key, command in SNAPSHOTS.items():
            raw = vm.run(label+'-'+key, command, timeout=30, expected=None)
            if raw.returncode != 0 or raw.stderr or not raw.stdout.strip(): raise ValueError('snapshot unread: '+key)
            values[key] = raw.stdout.decode()
        save_json(out/(label+'-snapshot.json'), values)
        return values

    def inventory(label):
        values = {}
        for obj, field, count, extra in [('bm.pppoe', 'sessions', args.wan, {}),
                ('bm.wanbind', 'assignments', args.lan, {'instance': 'rig_clients'})]:
            rows = []
            while len(rows) < count:
                body = json.dumps({**extra, 'offset': len(rows), 'limit': 500})
                raw = vm.run(label+'-'+field+'-'+str(len(rows)), 'ubus -t 10 call '+obj+' '+field+' '+shlex.quote(body), timeout=15, expected=None)
                if raw.returncode != 0: raise ValueError('inventory unavailable: '+field)
                reply = json.loads(raw.stdout)
                chunk, _ = PAGE(reply, field, len(rows), 500, count, field == 'sessions'); rows.extend(chunk)
            values[field] = rows
        save_json(out/(label+'-inventory.json'), values); reference_inventory(values)
        return values

    def await_recovery(label, before_processes=None, *, require_recreated=True, seconds=600):
        start, attempt, pending = time.monotonic(), 0, 'no reply'
        observations = []
        while time.monotonic()-start < seconds:
            prefix = label+'-'+str(attempt)
            observed = {'attempt': attempt, 'at': dt.datetime.now(dt.timezone.utc).isoformat()}
            try:
                values = []
                for obj in ['bm.agent', 'bm.pppoe', 'bm.wanbind']:
                    raw = vm.run(prefix+'-'+obj, 'ubus -t 10 call '+obj+' info {}', timeout=15, expected=None)
                    value = json.loads(raw.stdout) if raw.returncode == 0 else {}
                    values.append(value if isinstance(value, dict) else {})
                agent, ppp, binder = values
                instance = next((r for r in binder.get('instances', []) if r.get('id') == 'rig_clients'), {})
                if not (agent.get('interfaces', {}).get('complete') is True and ppp.get('read') is True
                        and ppp.get('complete') is True and binder.get('read') is True and binder.get('complete') is True
                        and instance.get('bound') == args.lan and instance.get('waiting') == 0):
                    raise ValueError('RPC workload still unread/incomplete/unbound')
                fast = agent.get('native', {})
                if not (agent.get('backend') == 'ucode' and fast.get('rulesSafe') is True
                        and fast.get('compatible') is True and fast.get('autoQualified') is False
                        and agent.get('guard', {}).get('armed') is False):
                    raise ValueError('expected compatible ucode without guard')
                state, inv = snapshot(prefix), inventory(prefix)
                after_processes = processes(prefix)
                daemon_rows = processes(prefix+'-daemons', platform=False)
                proof, changed = None, None
                if previous_state is not None:
                    for key in STABLE_KEYS:
                        if state[key] != report['before'][key]: raise ValueError('changed baseline '+key)
                    proof = kernel_proof(previous_state, state, previous_inventory, inv, require_recreated=require_recreated,
                                         allow_remap=report['allocationPolicy']['remap'])
                else:
                    kernel_proof(state, state, inv, inv, require_recreated=False)
                if before_processes is not None: changed = netifd_restarted(before_processes, after_processes)
                observed['complete'] = True; observations.append(observed)
                save_json(out/(label+'-observations.json'), observations)
                return state, inv, {'kernelProof': proof, 'platformProof': changed, 'daemonProcesses': daemon_rows}
            except (ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                pending = str(error); observed.update(complete=False, pendingReason=type(error).__name__+': '+pending)
                observations.append(observed); save_json(out/(label+'-observations.json'), observations)
            attempt += 1; time.sleep(4)
        raise RuntimeError('network did not recover within '+str(seconds)+' seconds: '+pending)

    def forwarding(label):
        directory = out/label; directory.mkdir()
        child_plan = plan_case('forwarding', profile, options, directory/'raw.json')
        child = dict(label=label, plan=child_plan, complete=False); report['children'].append(child); vm.save()
        child['exit'] = execute(child_plan['argv'], directory/'stdout.log', directory/'stderr.log', child_plan['timeoutSeconds'], 'maintenance', 'scale')
        raw = json.loads((directory/'raw.json').read_text()); child['rawSha256'] = fingerprint(directory/'raw.json')
        child['complete'] = child['exit'] == 0 and raw.get('complete') is True
        vm.check(label+' all TCP/UDP and peer kernel passed', child['complete'])

    def disarm():
        nonlocal armed
        vm.console('touch '+vm.remote+'/disarm-'+str(current), 'disarm-'+str(current)); time.sleep(3)
        pid = vm.read('watchdog-pid-'+str(current), 'cat '+vm.remote+'/watchdog-'+str(current)+'.pid').decode().strip()
        vm.check('watchdog PID numeric', pid.isdigit()); vm.run('watchdog-exited-'+str(current), 'test ! -d /proc/'+pid)
        report['cycles'][-1]['watchdogExited'] = True; armed = False
        fired = vm.run('watchdog-used-'+str(current), 'test -e '+vm.remote+'/fired-'+str(current), expected=None)
        vm.check('watchdog marker read', fired.returncode in [0, 1])
        report['cycles'][-1]['watchdogFired'] = fired.returncode == 0

    if args.plan:
        report.update(planReady=True, state='planned; no VM contact', forwarding=plan)
        vm.save(); print(json.dumps({'planReady': True})); return 0
    if lock_descriptor is not None: verify_target_lock(profile, lock_descriptor)
    with target_lock(profile) if lock_descriptor is None else contextlib.nullcontext():
        try:
            vm.ownership(); board = vm.call('board', 'system', 'board')
            vm.check('reference firmware', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                     and board['release']['target'] == 'x86/64' and board['release']['version'] == '25.12.5'
                     and board['release']['revision'] == 'r33051-f5dae5ece4')
            vm.run('clean-ucode-config', 'pending=$(uci changes) && test -z "$pending" && test "$(uci get bm_agent.main.native)" = 0')
            info = vm.call('allocation-policy', 'bm.wanbind', 'info')
            bindings = vm.call('manual-bindings', 'bm.wanbind', 'bindings', {'source': 'manual', 'offset': 0, 'limit': 1})
            report['allocationPolicy'] = allocation_policy(info, bindings, args.lan)
            previous_state, previous_inventory, _ = await_recovery('initial', require_recreated=False)
            report['before'], report['beforeInventory'] = previous_state, previous_inventory
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(previous_state['boot'].strip()), 'preflight')
            vm.run('prepare', 'umask 077; mkdir '+vm.remote+' && tar -C /etc -cf '+vm.remote+'/config-backup.tar config')
            backup = subprocess.run(vm.ssh+['cat '+vm.remote+'/config-backup.tar'], check=True, capture_output=True, timeout=40).stdout
            private = vm.root/'recovery'/vm.stamp; private.mkdir(parents=True, mode=0o700)
            (private/'config-backup.tar').write_bytes(backup); os.chmod(private/'config-backup.tar', 0o600)
            report['privateBackup'] = dict(path=str(private/'config-backup.tar'), sha256=digest(backup))
            vm.check('backup checksum', vm.read('backup-hash', 'sha256sum '+vm.remote+'/config-backup.tar').decode().split()[0] == digest(backup))
            config = previous_state['config'].encode(); vm.upload('config.sha256', config)
            vm.upload('network-body.sh', network_script(vm.remote, previous_state['boot'].strip(), digest(config)).encode())
            vm.upload('network.sh', ('#!/bin/sh\nsh '+vm.remote+'/network-body.sh "$@" 9>'+vm.remote+'/network.lock\n').encode())
            vm.run('syntax', 'sh -n '+vm.remote+'/network-body.sh')
            vm.console('sh '+vm.remote+'/network.sh verify', 'verify'); prepared = True
            forwarding('forwarding-before')
            for cycle in range(1, args.cycles+1):
                current = cycle; row = dict(cycle=cycle, complete=False, watchdogExited=False)
                report['cycles'].append(row); vm.save(); before_processes = processes('cycle-'+str(cycle)+'-before')
                watchdog = f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog-{cycle}.pid
i=0
while [ "$i" -lt 390 ]; do
[ ! -f {vm.remote}/disarm-{cycle} ] || exit 0
sleep 2
i=$((i+1))
done
touch {vm.remote}/fired-{cycle}
sh {vm.remote}/network.sh recover
'''
                action = f'''#!/bin/sh
trap '' HUP
sh {vm.remote}/network.sh restart
bm_code=$?
printf '%s\\n' "$bm_code" > {vm.remote}/restart-{cycle}.exit
exit "$bm_code"
'''
                vm.upload('watchdog-'+str(cycle)+'.sh', watchdog.encode())
                vm.upload('restart-'+str(cycle)+'.sh', action.encode())
                vm.run('arm-'+str(cycle), 'sh '+vm.remote+'/watchdog-'+str(cycle)+'.sh >'+vm.remote+'/watchdog-'+str(cycle)+'.log 2>&1 </dev/null &')
                armed = True; time.sleep(1)
                vm.run('watchdog-alive-'+str(cycle), 'kill -0 $(cat '+vm.remote+'/watchdog-'+str(cycle)+'.pid)')
                start = clock_snapshot()
                launched = True
                vm.console('(sh '+vm.remote+'/restart-'+str(cycle)+'.sh >'+vm.remote+'/restart-'+str(cycle)+'.log 2>&1 </dev/null &)', 'launch-'+str(cycle))
                state, inv, proof = await_recovery('cycle-'+str(cycle), before_processes)
                row.update(proof, recoveryClock=clock_interval(start))
                row['recoveredSeconds'] = row['recoveryClock']['elapsedSeconds']
                code = vm.read('restart-exit-'+str(cycle), 'cat '+vm.remote+'/restart-'+str(cycle)+'.exit').decode().strip()
                row['restartExit'] = int(code) if code.isdigit() else None
                vm.read('restart-log-'+str(cycle), 'cat '+vm.remote+'/restart-'+str(cycle)+'.log')
                vm.check('restart command succeeded', row['restartExit'] == 0)
                disarm(); vm.check('recovered without watchdog', row['watchdogFired'] is False)
                forwarding('forwarding-cycle-'+str(cycle)); row['complete'] = True
                previous_state, previous_inventory = state, inv; vm.save()
            report['restored'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__+': '+str(error)
        finally:
            if prepared and report.get('error'):
                try:
                    # A forwarding/tool failure does not automatically justify
                    # another outage. Observe first; only repair a changed VM.
                    try:
                        await_recovery('recovery-observe', require_recreated=False, seconds=30)
                    except (ValueError, RuntimeError, subprocess.TimeoutExpired):
                        if not launched: raise
                        vm.console('sh '+vm.remote+'/network.sh recover', 'recover-network', seconds=180)
                        await_recovery('recovered', require_recreated=False)
                    if armed: disarm()
                    forwarding('forwarding-recovered'); report['restored'] = True
                except (Exception, KeyboardInterrupt) as error:
                    report['recoveryError'] = type(error).__name__+': '+str(error)
            try:
                report['inputsUnchanged'] = (report['toolHashes'] == source_hashes()
                    and report['profileSha256'] == fingerprint(args.profile) and report['wireSha256'] == fingerprint(wire))
            except Exception as error: report['provenanceError'] = str(error)
            report['complete'] = completed(report); report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat(); vm.save()
    print(json.dumps({k: report.get(k) for k in ['complete', 'restored', 'error', 'recoveryError']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
