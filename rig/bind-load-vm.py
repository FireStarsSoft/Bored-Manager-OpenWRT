#!/usr/bin/env python3
"""Verify real DHCP clients, then optionally seat them on the isolated VM.

Without --apply this only reads. Every invocation records the actual leases and
namespace addresses; creating namespaces alone is never counted as client load.
"""
import argparse
import datetime as dt
import json
import ipaddress
import os
import pathlib
import shlex
import subprocess

from observe import ssh_args
from dhcp_wire import active_leases, verified_clients


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires RIG_TARGET=vm and RIG_MODE=maintenance')


def inspect_client(namespace, interfaces, pairs, lan):
    addresses = [a for one in interfaces for a in one.get('addr_info', []) if a['family'] == 'inet']
    mac = interfaces[0].get('address', '').lower() if interfaces else None
    prefix_ok = len(addresses) == 1 and addresses[0].get('prefixlen') == lan.network.prefixlen
    if prefix_ok:
        ip = ipaddress.ip_address(addresses[0]['local'])
        prefix_ok = ip in lan.network and ip not in (lan.ip, lan.network.network_address, lan.network.broadcast_address)
    leased = len(addresses) == 1 and (mac, addresses[0]['local']) in pairs
    return {'namespace': namespace, 'mac': mac, 'addresses': [a['local'] for a in addresses],
            'prefixLengths': [a.get('prefixlen') for a in addresses], 'leased': leased,
            'lanMatches': prefix_ok, 'ready': leased and prefix_ok}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--identity', required=True)
    parser.add_argument('--known-hosts', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--clients', type=int, default=500)
    parser.add_argument('--clients-per-wan', type=int, default=1,
                        help='binding share setting; use 2 for 1000 clients / 500 WAN, 0 for unlimited')
    parser.add_argument('--wire-clients', help='successful dhcp-wire-vm.py evidence instead of host namespaces')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    require_vm(os.environ)
    if not 1 <= args.clients <= 5000:
        parser.error('clients must be 1..5000')
    if args.clients_per_wan < 0:
        parser.error('clients per WAN must be non-negative; the module checks its technical maximum')
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    evidence = {'schema': 1, 'target': 'vm', 'requestedClients': args.clients,
                'clientsPerWan': args.clients_per_wan,
                'at': dt.datetime.now(dt.timezone.utc).isoformat(),
                'results': [], 'clients': [], 'complete': False, 'applied': False}
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)

    def remote(command, as_json=True):
        result = subprocess.run(ssh + [command], input='', capture_output=True, text=True, timeout=240)
        evidence['results'].append({'command': command, 'exit': result.returncode,
                                    'raw': result.stdout, 'error': result.stderr})
        result.check_returncode()
        return json.loads(result.stdout) if as_json else result.stdout

    def call(method, payload):
        return remote('ubus -t 180 call bm.wanbind ' + method + ' ' + shlex.quote(json.dumps(payload)))

    try:
        board = remote('ubus call system board')
        if board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('the endpoint is not the isolated QEMU VM')
        if remote('ubus call bm.agent info').get('backend') != 'ucode':
            raise RuntimeError('record the ucode baseline before installing native')
        lan = remote('ubus call network.interface.lan status')
        address = lan.get('ipv4-address', [])
        if lan.get('up') is not True or len(address) != 1 or address[0].get('address') != '10.10.0.1':
            raise RuntimeError('the isolated LAN is not up at 10.10.0.1')
        network = ipaddress.ip_interface(f"{address[0]['address']}/{address[0]['mask']}")
        evidence['lan'] = str(network)
        leases = remote('cat /tmp/dhcp.leases', as_json=False)
        now = int(remote('date +%s', as_json=False).strip())
        pairs = active_leases(leases, now)
        if args.wire_clients:
            recorded = json.loads(pathlib.Path(args.wire_clients).read_text())
            rows = verified_clients(recorded, network,
                remote('cat /proc/sys/kernel/random/boot_id', as_json=False).strip(), args.clients, pairs)
            evidence['clientSource'] = 'DHCP wire emulation; forwarding not yet established'
            for row in rows:
                # inspect_client checks against the CURRENT server lease file.
                interfaces = [{'address': row['mac'], 'addr_info': [{
                    'family': 'inet', 'local': row['ip'], 'prefixlen': network.network.prefixlen}]}]
                evidence['clients'].append(inspect_client(None, interfaces, pairs, network))
        else:
            evidence['clientSource'] = 'independent host network namespaces'
            for index in range(1, args.clients + 1):
                namespace = 'bmr-c' + str(index).zfill(3)
                result = subprocess.run(['ip', '-n', namespace, '-j', 'addr', 'show', 'dev', 'eth0'],
                                        capture_output=True, text=True, check=True, timeout=5)
                interfaces = json.loads(result.stdout)
                evidence['clients'].append(inspect_client(namespace, interfaces, pairs, network))
        ips = [r['addresses'][0] for r in evidence['clients'] if r['ready']]
        evidence['leasedClients'] = sum(r['leased'] for r in evidence['clients'])
        evidence['readyClients'] = len(ips)
        if len(set(ips)) != args.clients:
            raise RuntimeError('not every client has a distinct active DHCP lease and correct LAN subnet mask')
        spec = {'id': 'rig_clients', 'lan': 'lan', 'carrier': 'eth2', 'enabled': True,
                'clients_per_wan': args.clients_per_wan, 'sticky': True, 'rule_pref_base': 20000,
                'catch_all_pref': 30000, 'catch_all_table': 253}
        checked = call('instance_check', spec)
        if checked.get('ok') is not True:
            raise RuntimeError('binding preflight refused; inspect findings before applying')
        if args.apply:
            applied = call('instance_set', {**spec, 'guard': 'off'})
            evidence['applied'] = applied.get('ok') is True
            if not evidence['applied']:
                raise RuntimeError('binding instance was refused or only partly applied')
        evidence['info'] = remote('ubus call bm.wanbind info')
        evidence['complete'] = True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        evidence['error'] = str(error)
    finally:
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(json.dumps({k: evidence.get(k) for k in ['complete', 'applied', 'leasedClients', 'error']}))
    return 0 if evidence['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
