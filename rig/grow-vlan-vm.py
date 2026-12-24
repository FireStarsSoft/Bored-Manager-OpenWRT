#!/usr/bin/env python3
"""Grow the reference rig500 VLAN pool on bm-scale-s500 :2222 once only."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
import time
from observe import ssh_args
from direct_load import payload_args


def expected_record(count):
    if type(count) is not int or not 1 <= count <= 500:
        raise ValueError('reference VLAN pool count must be 1..500')
    return {'id': 'rig500', 'prefix': 'r5', 'mode': 'multi', 'carrier': 'eth2',
            'carrierMode': 'vlan', 'macMode': 'auto', 'tableBase': 10000, 'zone': 'bmwanpool',
            'credentialsMatch': True, 'slots': list(range(101, 101 + count))}


def validate_previous(previous, count, wanted):
    expected_record(wanted)
    if type(count) is not int or not 1 <= count < wanted or previous != expected_record(count):
        raise ValueError('pool must match the exact smaller preceding workload; no replay or shrinking')


RECORD = r'''
import * as records from 'bm.pppoe.ctl.records';
let one = records.pool('rig500');
printf('%J\n', one ? {
    id:one.id, prefix:one.prefix, mode:one.mode, carrier:one.carrier,
    carrierMode:one.carrierMode, macMode:one.macMode, tableBase:one.tableBase, zone:one.zone,
    credentialsMatch:one.username == 'rig' && one.password == 'rigpass',
    slots:map(one.members, m => m.vlan)
} : null);
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ['identity', 'known-hosts', 'output']:
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--previous-count', type=int, required=True)
    parser.add_argument('--count', type=int, required=True)
    args = parser.parse_args()
    if os.environ.get('RIG_TARGET') != 'vm' or os.environ.get('RIG_MODE') != 'maintenance':
        parser.error('requires isolated VM maintenance')
    validate_previous(expected_record(args.previous_count), args.previous_count, args.count)
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    report = {'vm': 'bm-scale-s500', 'ssh': '127.0.0.1:2222', 'complete': False,
              'previousCount': args.previous_count, 'count': args.count, 'at': time.time(), 'results': [],
              'sourceSha256': {n: hashlib.sha256(pathlib.Path(__file__).with_name(n).read_bytes()).hexdigest()
                               for n in ['grow-vlan-vm.py', 'observe.py', 'direct_load.py']}}
    output = pathlib.Path(args.output)
    with output.open('x') as stream: stream.write('{}\n')
    def save(): output.write_text(json.dumps(report, indent=2) + '\n')
    def remote(command, body=None, timeout=40):
        started = time.monotonic()
        result = subprocess.run(ssh + [command], input=body or '', text=True, capture_output=True, timeout=timeout)
        report['results'].append({'command': command, 'exit': result.returncode,
                                  'stdout': result.stdout, 'stderr': result.stderr,
                                  'elapsedSeconds': time.monotonic() - started})
        save()
        result.check_returncode()
        return result.stdout
    def call(obj, method='info', body=None):
        return json.loads(remote('ubus -t 20 call ' + obj + ' ' + method + ' ' + shlex.quote(json.dumps(body or {}))))
    spec = {'id': 'rig500', 'prefix': 'r5', 'mode': 'multi', 'carrier': 'eth2',
            'carrier_mode': 'vlan', 'mac_mode': 'auto', 'username': 'rig', 'password': 'rigpass',
            'table_base': 10000, 'zone': 'bmwanpool',
            'members': [{'vlan': v} for v in range(101, 101 + args.count)]}
    temporary = None
    def payload_call(method):
        nonlocal temporary
        temporary = remote('umask 077; mktemp /tmp/bm-pool.XXXXXX').strip()
        if not re.fullmatch(r'/tmp/bm-pool\.[A-Za-z0-9]{6}', temporary):
            temporary = None
            raise RuntimeError('unexpected payload path')
        remote('cat > ' + shlex.quote(temporary), json.dumps(spec))
        reply = json.loads(remote('ubus -t 300 call bm.pppoe ' + method + ' ' +
                                 shlex.quote(json.dumps(payload_args(method, 'rig500', temporary))), timeout=360))
        remote('rm -f ' + shlex.quote(temporary))
        temporary = None
        return reply
    try:
        board = call('system', 'board')
        if (board.get('hostname') != 'bm-scale-s500' or board.get('release', {}).get('target') != 'x86/64'
                or 'QEMU' not in board.get('model', '')):
            raise RuntimeError('not the reference load VM')
        report['bootId'] = remote('cat /proc/sys/kernel/random/boot_id').strip()
        info = call('bm.agent')
        if info.get('backend') != 'ucode' or info.get('guard', {}).get('armed'):
            raise RuntimeError('ucode with no armed guard required')
        pools = call('bm.pppoe')
        if pools.get('router', {}).get('flowOffload') is not True or [p['id'] for p in pools.get('pools', [])] != ['rig500']:
            raise RuntimeError('expected exactly one existing offloaded rig pool')
        report['before'] = json.loads(remote('ucode -', RECORD))
        validate_previous(report['before'], args.previous_count, args.count)
        sessions = call('bm.pppoe', 'sessions', {'offset': 0, 'limit': 500})
        rows = sessions.get('sessions', [])
        if (sessions.get('total') != args.previous_count or sessions.get('read') is not True
                or sessions.get('complete') is not True or sessions.get('capped') is not False
                or len(rows) != args.previous_count or len({r['section'] for r in rows}) != args.previous_count
                or any(r.get('status') != 'up' for r in rows)):
            raise RuntimeError('existing workload is not completely up')
        report['preflight'] = payload_call('pool_check')
        if report['preflight'].get('ok') is not True:
            raise RuntimeError('growth preflight refused; mutation not attempted')
        report['mutationAttemptedAt'] = time.time()
        save()
        # Fresh private source for the single mutation; never replay a timeout.
        report['applied'] = applied = payload_call('pool_set')
        changed = applied.get('changed', {})
        if (applied.get('ok') is not True or len(changed.get('added', [])) != args.count - args.previous_count
                or changed.get('removed')):
            raise RuntimeError('growth incomplete or unexpected removals; inspect retained state')
        report['after'] = json.loads(remote('ucode -', RECORD))
        if report['after'] != expected_record(args.count) or remote('cat /proc/sys/kernel/random/boot_id').strip() != report['bootId']:
            raise RuntimeError('read-back or boot differs')
        report['complete'] = True
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        report['error'] = str(error)
    finally:
        if temporary:
            try: remote('rm -f ' + shlex.quote(temporary))
            except Exception as error: report['cleanupError'] = str(error)
        save()
    print(json.dumps({k: report.get(k) for k in ['complete', 'error', 'previousCount', 'count']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
