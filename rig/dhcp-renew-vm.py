#!/usr/bin/env python3
"""Renew real leases through existing client network stacks on scale VM :2222.

This does not create clients, configure interfaces, repair bindings or reuse
old ACKs. A failed run retains its partial ACKs and cannot pass forwarding.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import subprocess

from dhcp_wire import active_leases, verified_clients
from dhcp_renew import exchange_renewals, inspect_client, lease_expirations, verify_extended
from elapsed_clock import now, clock_name
from observe import ssh_args
from rig_runner import save_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'wire-clients', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--clients', type=int, required=True)
    parser.add_argument('--rate', type=int, default=20)
    parser.add_argument('--window', type=int, default=4)
    args = parser.parse_args()
    if os.environ.get('RIG_TARGET') != 'vm' or os.environ.get('RIG_MODE') != 'maintenance' or os.geteuid() != 0:
        parser.error('requires root and isolated VM maintenance mode')
    if not 1 <= args.clients <= 1000 or not 1 <= args.rate <= 40 or not 1 <= args.window <= 8:
        parser.error('clients 1..1000, rate 1..40/s, window 1..8')
    if not hasattr(os, 'setns'):
        parser.error('Python with os.setns is required; run in Linux/WSL')
    output = pathlib.Path(args.output)
    with output.open('x') as stream:
        stream.write('{}\n')
    rig = pathlib.Path(__file__).parent
    source_names = ['dhcp-renew-vm.py', 'dhcp_renew.py', 'dhcp_wire.py', 'transport_clients.py', 'elapsed_clock.py', 'observe.py', 'rig_runner.py']
    def hashes():
        return {name: hashlib.sha256((rig / name).read_bytes()).hexdigest() for name in source_names}
    report = {'vm': 'bm-scale-s500', 'ssh': '127.0.0.1:2222', 'complete': False,
              'kind': 'DHCP unicast RENEWING through existing client namespaces', 'requested': args.clients,
              'acknowledged': 0, 'renewed': 0, 'reusedAcknowledged': 0, 'sent': 0,
              'elapsedClock': clock_name(), 'rateLimit': args.rate, 'window': args.window,
              'sourceSha256': hashes(), 'clients': []}
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    def remote(command):
        result = subprocess.run(ssh + [command], input=b'', capture_output=True, check=True, timeout=40)
        if result.stderr:
            raise RuntimeError('unexpected SSH diagnostic: ' + result.stderr.decode(errors='replace'))
        return result.stdout.decode()
    def leases():
        lines = remote('date +%s; cat /tmp/dhcp.leases').splitlines()
        return int(lines[0]), '\n'.join(lines[1:])
    start = now()
    host_namespace = os.stat('/proc/self/ns/net').st_ino
    config_command = 'find /etc/config -type f -exec sha256sum {} \\; | sort'
    try:
        report['board'] = json.loads(remote('ubus -t 15 call system board'))
        board = report['board']
        if board.get('hostname') != 'bm-scale-s500' or board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise ValueError('not the isolated bm-scale-s500 QEMU VM')
        report['guestBootId'] = remote('cat /proc/sys/kernel/random/boot_id').strip()
        lan_status = json.loads(remote('ubus -t 15 call network.interface.lan status'))
        addresses = lan_status.get('ipv4-address', [])
        if lan_status.get('up') is not True or len(addresses) != 1 or addresses[0]['address'] != '10.10.0.1':
            raise ValueError('dedicated rig LAN is not ready')
        lan = ipaddress.ip_interface(f"{addresses[0]['address']}/{addresses[0]['mask']}")
        report['lan'] = str(lan)
        bridge = pathlib.Path('/sys/class/net/bmr-lan')
        if not (bridge / 'bridge').is_dir():
            raise ValueError('isolated LAN bridge missing')
        ports = [item.name for item in (bridge / 'brif').iterdir()]
        if not ports or any(not name.startswith('bmr-') for name in ports):
            raise ValueError('isolated LAN bridge contains an unowned port')
        host_addresses = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'dev', 'bmr-lan']))
        if any(item.get('addr_info') for item in host_addresses):
            raise ValueError('isolated LAN bridge unexpectedly has a host IPv4 address')
        report['bridgePorts'] = ports
        report['configBefore'] = remote(config_command)
        wire = pathlib.Path(args.wire_clients).resolve()
        body = wire.read_bytes()
        report['input'] = {'path': str(wire), 'sha256': hashlib.sha256(body).hexdigest()}
        recorded = json.loads(body)
        server_now, text = leases()
        rows = verified_clients(recorded, lan, report['guestBootId'], args.clients, active_leases(text, server_now))
        report['leaseBefore'] = lease_expirations(text, rows, server_now)
        identities = []
        directory = pathlib.Path(args.identity).resolve().parent.parent / 'work' / 'transport-clients'
        # Validate every namespace before emitting the first renewal packet.
        for row in rows:
            identities.append(inspect_client(row, lan, directory))
        def checkpoint():
            save_json(output, report)
            print(json.dumps({'renewed': report['renewed'], 'requested': args.clients}), flush=True)
        exchange_renewals(rows, identities, lan, report, args.rate, args.window, checkpoint)
        # dnsmasq updates its lease file as part of the ACK; re-read actual
        # server state, never infer an expiry by adding the advertised duration.
        server_now, text = leases()
        report['leaseAfter'] = lease_expirations(text, report['clients'], server_now)
        verify_extended(report['leaseBefore'], report['leaseAfter'], report['clients'])
        verified_clients({**report, 'complete': True}, lan, report['guestBootId'], args.clients, active_leases(text, server_now))
        report['configUnchanged'] = report['configBefore'] == remote(config_command)
        report['bootUnchanged'] = report['guestBootId'] == remote('cat /proc/sys/kernel/random/boot_id').strip()
        report['inputUnchanged'] = hashlib.sha256(wire.read_bytes()).hexdigest() == report['input']['sha256']
        report['sourceUnchanged'] = hashes() == report['sourceSha256']
        report['namespaceRestored'] = os.stat('/proc/self/ns/net').st_ino == host_namespace
        report['complete'] = (report['renewed'] == args.clients and all(report[key] is True for key in
            ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged', 'namespaceRestored']))
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
    finally:
        report['elapsedSeconds'] = now()-start
        save_json(output, report)
    print(json.dumps({key: report.get(key) for key in ['complete', 'renewed', 'requested', 'error']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
