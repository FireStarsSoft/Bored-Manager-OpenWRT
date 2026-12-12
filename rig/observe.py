#!/usr/bin/env python3
"""Read-only inventory and repeated measurements for VM or real router.

Commands are fixed here: there is no arbitrary SSH command argument and no
install/restart/cache-drop/load generation in this entry point.
"""
import argparse
import datetime as dt
import json
import ipaddress
import math
import os
import pathlib
import statistics
import subprocess
import time
from elapsed_clock import now as elapsed_now, clock_name

INVENTORY = {
    'board': 'ubus call system board',
    'release': 'cat /etc/openwrt_release',
    'architecture': 'apk --print-arch',
    'kernel': 'uname -a',
    'memory': 'cat /proc/meminfo',
    'flash': 'df -k /overlay /tmp',
    'packages': 'apk info -v',
    'agent': 'ubus call bm.agent info',
}
READS = {
    'interfaces': "ubus call bm.agent interfaces '{\"limit\":50}'",
    'linkCounters': 'cat /proc/net/dev',
    'rules': 'ip -4 rule show',
    'routes': 'ip -4 route show table all',
    'agent': 'ubus call bm.agent info',
    'pppoe': "ubus call bm.pppoe sessions '{\"limit\":50}'",
    'binding': "ubus call bm.wanbind assignments '{\"limit\":50}'",
    'pppoeStats': 'ubus call bm.pppoe stats',
    'bindingStats': 'ubus call bm.wanbind stats',
    'processes': "for p in /proc/[0-9]*/cmdline; do case \"$(tr '\\000' ' ' <\"$p\" 2>/dev/null)\" in *'/usr/share/bm/agentd.uc'*|*'/usr/share/bm/pppoed.uc'*|*'/usr/share/bm/wanbindd.uc'*) d=${p%/*}; cat \"$d/status\" \"$d/stat\"; esac; done; cat /proc/uptime",
}


def router_endpoint(host, port):
    if not isinstance(host, str):
        raise ValueError('router requires an explicit IPv4 host from a private profile')
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError as error:
        raise ValueError('router host must be a literal IPv4 address') from error
    if (address.is_loopback or address.is_unspecified or address.is_multicast
            or int(address) == 0xffffffff or type(port) is not int or port != 22):
        raise ValueError('router requires a unicast non-loopback IPv4 host and port 22')
    return host


def ssh_args(target, host, port, identity, known_hosts):
    if target not in ('vm', 'router'):
        raise ValueError('target must be vm or router')
    if target == 'vm' and (host != '127.0.0.1' or type(port) is not int or port not in (2222, 2223)):
        raise ValueError('VM must use loopback and port 2222 or 2223')
    if target == 'router':
        router_endpoint(host, port)
    args = ['ssh', '-T', '-p', str(port), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2']
    if identity:
        args += ['-i', identity]
    if known_hosts:
        args += ['-o', 'UserKnownHostsFile=' + known_hosts]
    return args + ['root@' + host]


def read(ssh, command, runner=subprocess.run, clock=elapsed_now):
    elapsed_clock = clock_name() if clock is elapsed_now else 'injected clock'
    try:
        started = clock()
        result = runner(ssh + [command], input=b'', capture_output=True, timeout=25)
        text = result.stdout.decode('utf-8', errors='replace')
        return {'ok': result.returncode == 0, 'exit': result.returncode, 'elapsedClock': elapsed_clock,
                'sshRoundTripMs': round((clock() - started) * 1000, 3),
                'bytes': len(result.stdout), 'raw': text,
                'error': result.stderr.decode('utf-8', errors='replace') if result.returncode else None}
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        return {'ok': False, 'exit': None, 'sshRoundTripMs': None, 'bytes': None, 'elapsedClock': elapsed_clock,
                'raw': None, 'error': str(error)}


def summarize(samples):
    clocks = {sample.get('elapsedClock') for sample in samples if sample['ok']}
    if len(clocks) > 1:
        raise ValueError('Samples use different host elapsed clocks')
    values = sorted(s['sshRoundTripMs'] for s in samples if s['ok'] and s['sshRoundTripMs'] is not None)
    return {'samples': len(samples), 'successful': len(values), 'complete': len(values) == len(samples), 'elapsedClock': next(iter(clocks)) if clocks else None,
            'medianMs': statistics.median(values) if values else None,
            'p95Ms': values[math.ceil(.95 * len(values)) - 1] if len(values) >= 20 else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True, choices=['vm', 'router'])
    parser.add_argument('--host', help='Required for router: explicit IPv4 address from your private profile')
    parser.add_argument('--port', type=int, help='VM 2222/2223; production router 22')
    parser.add_argument('--identity')
    parser.add_argument('--known-hosts')
    parser.add_argument('--output', required=True)
    parser.add_argument('--measure', action='store_true')
    parser.add_argument('--samples', type=int, default=3)
    parser.add_argument('--interval', type=float, default=1)
    args = parser.parse_args()
    if not 3 <= args.samples <= 100 or not 1 <= args.interval <= 60:
        parser.error('samples must be 3..100 and interval 1..60 seconds')
    host, port = (args.host or '127.0.0.1', args.port if args.port is not None else 2222) if args.target == 'vm' else (args.host, args.port if args.port is not None else 22)
    if port not in ([2222, 2223] if args.target == 'vm' else [22]):
        parser.error('VM port must be 2222 or 2223; router port must be 22')
    try:
        ssh = ssh_args(args.target, host, port, args.identity, args.known_hosts)
    except ValueError as error:
        parser.error(str(error))
    evidence = {'schema': 1, 'target': args.target, 'host': host, 'port': port, 'mode': 'observe',
                'at': dt.datetime.now(dt.timezone.utc).isoformat(), 'calibrated': False,
                'timing': 'SSH round trip including connection and process startup, not daemon pass latency',
                'inventory': {}, 'measurements': {},
                'missing': ['controlled load, notify backlog, reconnect and recovery require maintenance',
                            'aggregate network dump can disconnect netifd at scale and requires maintenance',
                            'daemon pass latency and native A/B require dedicated instrumentation']}
    for key, command in INVENTORY.items():
        evidence['inventory'][key] = read(ssh, command)
        if key == 'board' and not evidence['inventory'][key]['ok']:
            evidence['missing'].append('target unreachable or SSH identity/host key unavailable')
            break
    if args.measure and evidence['inventory'].get('board', {}).get('ok'):
        for key, command in READS.items():
            samples = []
            for index in range(args.samples):
                if index:
                    time.sleep(args.interval)
                samples.append(read(ssh, command))
            evidence['measurements'][key] = {'summary': summarize(samples), 'samples': samples}
    all_reads = list(evidence['inventory'].values()) + [s for m in evidence['measurements'].values() for s in m['samples']]
    complete = len(evidence['inventory']) == len(INVENTORY) and all(s['ok'] for s in all_reads)
    evidence['complete'] = complete
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # Never replace an earlier observation; raw evidence can contain device names.
    fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(evidence, stream, indent=2)
        stream.write('\n')
    print(str(output) + (' (observations collected; not hardware acceptance)' if complete else ' (incomplete; see errors)'))
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
