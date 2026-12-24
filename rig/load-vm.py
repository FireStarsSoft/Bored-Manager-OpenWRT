#!/usr/bin/env python3
"""Create a bounded VLAN session workload on the isolated rig VM only.

Requires the bridges, VLANs and PPPoE server prepared by up.sh. The recorded
reply is evidence of creation, not evidence that all sessions connected.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import re
import shlex
import subprocess
import time
from elapsed_clock import now as elapsed_now, clock_name

from observe import ssh_args


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires RIG_TARGET=vm and RIG_MODE=maintenance')


def pool_spec(count=500, first=101):
    if not isinstance(count, int) or not isinstance(first, int) or not 1 <= count <= 500 or first < 1 or first + count - 1 > 4094:
        raise ValueError('a pool must fit 500 members and VLANs 1..4094')
    return {'id': 'rig500' if first == 101 else f'rig{first}', 'mode': 'multi',
            'prefix': 'r5' if first == 101 else f'r{first:x}', 'carrier': 'eth2',
            'username': 'rig', 'password': 'rigpass', 'table_base': 10000,
            'zone': 'bmwanpool', 'guard': 'off',
            'members': [{'vlan': vlan} for vlan in range(first, first + count)]}


def pool_specs(count, first):
    if count < 1 or first < 1 or first + count - 1 > 4094:
        raise ValueError('the requested workload does not fit one VLAN carrier (1..4094)')
    return [pool_spec(min(500, count - offset), first + offset) for offset in range(0, count, 500)]


def ensure_offload(pool_info, run):
    current = pool_info.get('router', {}).get('flowOffload')
    if current is True:
        # Reapplying this value reloads fw4, even when the UCI value is equal.
        # Its firmware dump consumer can disconnect netifd at high load.
        return {'alreadyEnabled': True, 'changed': False}
    if current is not False:
        raise RuntimeError('VM offload state was not read; prerequisite was not changed')
    tune = run('ubus -t 120 call bm.agent tune_set ' + shlex.quote(json.dumps({'flow_offload': True})))
    if tune.get('ok') is not True:
        raise RuntimeError('VM refused the offload prerequisite')
    return {'alreadyEnabled': False, 'changed': True, 'reply': tune}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--identity', required=True)
    parser.add_argument('--known-hosts', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--count', type=int, default=500)
    parser.add_argument('--vlan-from', type=int, default=101)
    args = parser.parse_args()
    require_vm(os.environ)
    specs = pool_specs(args.count, args.vlan_from)
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    evidence = {'schema': 1, 'target': 'vm', 'mode': 'maintenance',
                'at': dt.datetime.now(dt.timezone.utc).isoformat(),
                'requestedSessions': args.count, 'vlanFrom': args.vlan_from,
                'results': [], 'complete': False}
    # Reserve the evidence path before any side effects and retain failures too.
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    temporary = None
    def run(command, data=None, as_json=True):
        start = elapsed_now()
        result = subprocess.run(ssh + [command], input=data, capture_output=True, text=True, timeout=360)
        row = {'command': command, 'exit': result.returncode, 'raw': result.stdout,
               'error': result.stderr, 'elapsedClock': clock_name(), 'elapsedMs': round((elapsed_now() - start) * 1000, 3)}
        evidence['results'].append(row)
        if result.returncode:
            raise RuntimeError(result.stderr)
        return json.loads(result.stdout) if as_json else result.stdout
    try:
        board = run('ubus call system board')
        if board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('the loopback endpoint is not the isolated QEMU x86/64 VM')
        info = run('ubus call bm.agent info')
        if info.get('backend') != 'ucode':
            raise RuntimeError('record the ucode baseline before installing native')
        pools = run('ubus call bm.pppoe info')
        if any(pool.get('id') in {spec['id'] for spec in specs} for pool in pools.get('pools', [])):
            raise RuntimeError('pool already exists; inspect its state instead of replaying creation')
        evidence['offloadPrerequisite'] = ensure_offload(pools, run)
        # Same credential-safe path as the app. Large specs also exceed
        # Dropbear's exec-command limit if embedded in an SSH argument.
        evidence['createdSessions'] = 0
        for spec in specs:
            temporary = run('umask 077; mktemp /tmp/bm-pool.XXXXXX', as_json=False).strip()
            if not re.fullmatch(r'/tmp/bm-pool\.[A-Za-z0-9]{6}', temporary):
                temporary = None
                raise RuntimeError('unexpected temporary payload path')
            run('umask 077; cat > ' + shlex.quote(temporary), json.dumps(spec), as_json=False)
            result = run('ubus -t 300 call bm.pppoe pool_create ' + shlex.quote(json.dumps({
                'id': spec['id'], 'source': temporary, 'guard': 'off'})))
            if result.get('ok') is not True or result.get('created') != len(spec['members']):
                raise RuntimeError('workload creation incomplete; inspect the recorded refusal')
            evidence['createdSessions'] += result['created']
        evidence['complete'] = True
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        evidence['error'] = str(error)
    finally:
        if temporary:
            try:
                run('rm -f ' + shlex.quote(temporary), as_json=False)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                evidence['cleanupError'] = 'payload cleanup failed'
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(args.output + (' (created; connection count still needs verification)' if evidence['complete'] else ' (failed; see evidence)'))
    return 0 if evidence['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
