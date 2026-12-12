#!/usr/bin/env python3
"""Restart the three ucode daemons on bm-scale-s500 :2222 and prove recovery.

Reference one-pool/one-LAN workload only. No cold boot/network restart claim.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import runpy
import shlex
import subprocess
import time

from daemon_recovery import identities, restarted, service_script
from elapsed_clock import clock_name, snapshot as clock_snapshot, interval as clock_interval
from lab_session import LabSession, digest
from reconnect_proof import mappings
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute, fingerprint, save_json, source_hashes, target_lock
from rule_equivalence import prove

REFERENCE = runpy.run_path(str(RIG/'reconnect-window.py'))
SNAPSHOTS, PAGE = REFERENCE['SNAPSHOTS'], REFERENCE['PAGE']


def completed(report):
    rows = report.get('cycles', [])
    return (type(report.get('requestedCycles')) is int and 1 <= report['requestedCycles'] <= 3
            and len(rows) == report['requestedCycles'] and report.get('restored') is True
            and report.get('inputsUnchanged') is True
            and not any(report.get(k) for k in ['error', 'recoveryError', 'provenanceError'])
            and all(r.get('complete') is True and r.get('watchdogExited') is True and r.get('watchdogFired') is False
                    and set(r.get('restarted', {})) == {'agentd', 'pppoed', 'wanbindd'} for r in rows)
            and len(report.get('children', [])) == len(rows)+1
            and all(r.get('complete') is True for r in report['children']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'out', 'wire-clients']: parser.add_argument('--'+name, required=True)
    for name in ['wan', 'lan']: parser.add_argument('--'+name, type=int, required=True)
    parser.add_argument('--cycles', type=int, default=3)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args()
    if not args.maintenance or (not args.plan and os.geteuid() != 0): parser.error('root and --maintenance required; offline --plan needs no root')
    profile = load_profile(args.profile)
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if not 1 <= args.cycles <= 3 or not 1 <= args.wan <= 500 or not 1 <= args.lan <= 1000:
        parser.error('cycles 1..3, WAN 1..500 and LAN IP 1..1000')
    out, wire = pathlib.Path(args.out).resolve(), pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not wire.is_file(): parser.error('external evidence and real DHCP proof required')
    options = {**vars(args), 'wire_clients': str(wire)}
    plan = plan_case('forwarding', profile, options, out/'unused.json')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = dict(schema=1, case='module-daemon-restarts', complete=False, qualified=False,
                  target=profile['name'], ssh='127.0.0.1:2222', backend='ucode', requestedCycles=args.cycles,
                  elapsedClock=clock_name(),
                  requestedLoad={'wan': args.wan, 'lan': args.lan}, cycles=[], children=[], restored=False,
                  startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), toolHashes=source_hashes(),
                  profileSha256=fingerprint(args.profile), wireSha256=fingerprint(wire),
                  qualification='one reference topology; not cold boot, network restart or 24-hour endurance')
    vm = LabSession(profile, out, report); vm.save()
    prepared, armed, current = False, False, None

    def processes(label):
        rows = json.loads(vm.run(label+'-processes', 'ucode -', (RIG/'daemon-processes.uc').read_bytes()).stdout)
        identities(rows); save_json(out/(label+'-processes.json'), rows)
        return rows

    def snapshot(label):
        values = {}
        for key, command in SNAPSHOTS.items():
            value = vm.run(label+'-'+key, command)
            vm.check(label+' readable '+key, not value.stderr and bool(value.stdout.strip()))
            values[key] = value.stdout.decode()
        save_json(out/(label+'-snapshot.json'), values)
        return values

    def inventory(label):
        values = {}
        for obj, field, count, extra in [('bm.pppoe', 'sessions', args.wan, {}),
                ('bm.wanbind', 'assignments', args.lan, {'instance': 'rig_clients'})]:
            rows = []
            while len(rows) < count:
                reply = vm.call(label+'-'+field+'-'+str(len(rows)), obj, field, {**extra, 'offset': len(rows), 'limit': 500})
                chunk, _ = PAGE(reply, field, len(rows), 500, count, field == 'sessions'); rows.extend(chunk)
            values[field] = rows
        mappings(values); save_json(out/(label+'-inventory.json'), values)
        return values

    def ready(label):
        start, attempt = time.monotonic(), 0
        while time.monotonic()-start < 180:
            values = []
            for obj in ['bm.agent', 'bm.pppoe', 'bm.wanbind']:
                raw = vm.run(label+'-'+obj+'-'+str(attempt), 'ubus -t 10 call '+obj+' info {}', timeout=15, expected=None)
                try: value = json.loads(raw.stdout) if raw.returncode == 0 else {}
                except ValueError: value = {}
                values.append(value if isinstance(value, dict) else {})
            agent, ppp, binder = values
            instance = next((r for r in binder.get('instances', []) if r.get('id') == 'rig_clients'), {})
            if (agent.get('interfaces', {}).get('complete') is True and ppp.get('read') is True
                    and ppp.get('complete') is True and binder.get('read') is True and binder.get('complete') is True
                    and instance.get('bound') == args.lan and instance.get('waiting') == 0):
                fast = agent.get('native', {})
                vm.check(label+' compatible ucode without guard', agent.get('backend') == 'ucode'
                         and fast.get('rulesSafe') is True and fast.get('compatible') is True
                         and fast.get('autoQualified') is False and agent.get('guard', {}).get('armed') is False)
                return time.monotonic()-start
            attempt += 1; time.sleep(2)
        raise RuntimeError('daemons did not recover complete workload within 180 seconds')

    def stable(label):
        state, inv = snapshot(label), inventory(label)
        for key in SNAPSHOTS:
            if key != 'rules': vm.check(label+' preserves '+key, state[key] == report['before'][key])
        proof = prove(report['before']['rules'], state['rules'], report['before']['routes'], state['routes'],
                      [row['ip'] for row in inv['assignments']])
        vm.check(label+' mapping preserved', mappings(inv) == mappings(report['beforeInventory']))
        prefs = lambda data: sorted((row['ip'], row['pref']) for row in data['assignments'])
        vm.check(label+' assignment priorities preserved', prefs(inv) == prefs(report['beforeInventory']))
        save_json(out/(label+'-kernel-proof.json'), proof)
        return proof

    def forwarding(label):
        directory = out/label; directory.mkdir()
        child_plan = plan_case('forwarding', profile, options, directory/'raw.json')
        child = {'label': label, 'plan': child_plan, 'complete': False}; report['children'].append(child); vm.save()
        child['exit'] = execute(child_plan['argv'], directory/'stdout.log', directory/'stderr.log', child_plan['timeoutSeconds'], 'maintenance', 'scale')
        raw = json.loads((directory/'raw.json').read_text()); child['rawSha256'] = fingerprint(directory/'raw.json')
        child['complete'] = child['exit'] == 0 and raw.get('complete') is True
        vm.check(label+' all TCP/UDP and peer kernel passed', child['complete'])

    def disarm():
        nonlocal armed
        vm.run('disarm-'+str(current), 'touch '+vm.remote+'/disarm-'+str(current)); time.sleep(3)
        pid = vm.read('watchdog-pid-'+str(current), 'cat '+vm.remote+'/watchdog-'+str(current)+'.pid').decode().strip()
        vm.check('watchdog PID numeric', pid.isdigit()); vm.run('watchdog-exited-'+str(current), 'test ! -d /proc/'+pid)
        report['cycles'][-1]['watchdogExited'] = True; armed = False
        vm.run('watchdog-not-needed-'+str(current), 'test ! -e '+vm.remote+'/fired-'+str(current))
        report['cycles'][-1]['watchdogFired'] = False

    if args.plan:
        report.update(planReady=True, state='planned; no VM contact', forwarding=plan)
        vm.save(); print(json.dumps({'planReady': True})); return 0
    with target_lock(profile):
        try:
            vm.ownership(); board = vm.call('board', 'system', 'board')
            vm.check('reference firmware', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                     and board['release']['target'] == 'x86/64' and board['release']['version'] == '25.12.5'
                     and board['release']['revision'] == 'r33051-f5dae5ece4')
            vm.run('clean-ucode-config', 'pending=$(uci changes) && test -z "$pending" && test "$(uci get bm_agent.main.native)" = 0')
            ready('initial'); report['before'] = snapshot('before'); report['beforeInventory'] = inventory('before')
            processes('before')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(report['before']['boot'].strip()), 'preflight')
            vm.run('prepare', 'umask 077; mkdir '+vm.remote+' && tar -C /etc -cf '+vm.remote+'/config-backup.tar config')
            backup = subprocess.run(vm.ssh+['cat '+vm.remote+'/config-backup.tar'], check=True, capture_output=True, timeout=40).stdout
            private = vm.root/'recovery'/vm.stamp; private.mkdir(parents=True, mode=0o700)
            (private/'config-backup.tar').write_bytes(backup); os.chmod(private/'config-backup.tar', 0o600)
            report['privateBackup'] = {'path': str(private/'config-backup.tar'), 'sha256': digest(backup)}
            vm.check('backup checksum', vm.read('backup-hash', 'sha256sum '+vm.remote+'/config-backup.tar').decode().split()[0] == digest(backup))
            config = report['before']['config'].encode(); vm.upload('config.sha256', config)
            vm.upload('service-body.sh', service_script(vm.remote, report['before']['boot'].strip(), digest(config)).encode())
            vm.upload('service.sh', ('#!/bin/sh\nsh '+vm.remote+'/service-body.sh "$@" 9>'+vm.remote+'/service.lock\n').encode())
            vm.run('syntax', 'sh -n '+vm.remote+'/service-body.sh')
            vm.console('sh '+vm.remote+'/service.sh verify', 'verify'); prepared = True
            forwarding('forwarding-before')
            for cycle in range(1, args.cycles+1):
                current = cycle; row = dict(cycle=cycle, complete=False, watchdogExited=False)
                report['cycles'].append(row); vm.save(); before = processes('cycle-'+str(cycle)+'-before')
                script = f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog-{cycle}.pid
i=0
while [ "$i" -lt 150 ]; do
[ ! -f {vm.remote}/disarm-{cycle} ] || exit 0
sleep 2
i=$((i+1))
done
touch {vm.remote}/fired-{cycle}
sh {vm.remote}/service.sh recover
'''
                vm.upload('watchdog-'+str(cycle)+'.sh', script.encode())
                vm.run('arm-'+str(cycle), 'sh '+vm.remote+'/watchdog-'+str(cycle)+'.sh >'+vm.remote+'/watchdog-'+str(cycle)+'.log 2>&1 </dev/null &')
                armed = True; time.sleep(1)
                vm.run('watchdog-alive-'+str(cycle), 'kill -0 $(cat '+vm.remote+'/watchdog-'+str(cycle)+'.pid)')
                start = clock_snapshot()
                vm.run('restart-'+str(cycle), 'sh '+vm.remote+'/service.sh restart', timeout=120)
                ready('cycle-'+str(cycle)); row['recoveryClock'] = clock_interval(start)
                row['readySeconds'] = row['recoveryClock']['elapsedSeconds']
                row['kernelProof'] = stable('cycle-'+str(cycle))
                row['restarted'] = restarted(before, processes('cycle-'+str(cycle)+'-after'))
                disarm(); forwarding('forwarding-cycle-'+str(cycle)); row['complete'] = True; vm.save()
            report['restored'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__+': '+str(error)
        finally:
            if prepared and report.get('error'):
                try:
                    vm.console('sh '+vm.remote+'/service.sh recover', 'recover-daemons')
                    ready('recovered'); stable('recovered'); processes('recovered')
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
