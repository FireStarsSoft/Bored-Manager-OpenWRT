#!/usr/bin/env python3
"""Capture DHCP state before a VM boot, or renew existing clients after it.

This tool never boots the VM, restores its lease file, creates client namespaces
or replaces client addresses. A NAK/timeout remains a failed recovery attempt.
"""
import argparse
import contextlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess

from dhcp_boot import before_boot_clients, check_current_leases
from dhcp_renew import exchange_renewals, inspect_client, lease_expirations, verify_extended
from dhcp_wire import active_leases, verified_clients
from elapsed_clock import now, clock_name
from lab_session import LabSession, digest
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, source_hashes, target_lock, verify_target_lock


def main(argv=None, *, lock_descriptor=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'input', 'output']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--phase', choices=['capture', 'renew'], required=True)
    parser.add_argument('--input-sha256', help='required pinned before-boot snapshot digest for renew')
    parser.add_argument('--clients', type=int, required=True)
    parser.add_argument('--rate', type=int, default=20)
    parser.add_argument('--window', type=int, default=4)
    parser.add_argument('--maintenance', action='store_true')
    args = parser.parse_args(argv)
    if not args.maintenance or os.geteuid() != 0 or not hasattr(os, 'setns'):
        parser.error('root, Linux/WSL os.setns and explicit --maintenance required')
    profile = load_profile(args.profile)
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if not 1 <= args.clients <= 1000 or not 1 <= args.rate <= 40 or not 1 <= args.window <= 8:
        parser.error('clients 1..1000, rate 1..40, window 1..8')
    if args.phase == 'renew' and not re.fullmatch(r'[0-9a-f]{64}', args.input_sha256 or ''):
        parser.error('renew requires the snapshot SHA-256 recorded before boot')
    source, output = pathlib.Path(args.input).resolve(), pathlib.Path(args.output).resolve()
    if output.is_relative_to(RIG.parent) or not source.is_file(): parser.error('external output and saved input required')
    body = source.read_bytes()
    if args.input_sha256 and digest(body) != args.input_sha256: parser.error('input digest differs from the pinned snapshot')
    saved = json.loads(body)
    with output.open('x') as stream: stream.write('{}\n')
    report = dict(schema=1, vm='bm-scale-s500', ssh='127.0.0.1:2222', complete=False,
                  case='DHCP-before-boot' if args.phase == 'capture' else 'DHCP-renew-after-boot',
                  requested=args.clients, acknowledged=0, renewed=0, reusedAcknowledged=0, sent=0, clients=[],
                  input={'path': str(source), 'sha256': digest(body)}, sourceSha256=source_hashes(),
                  profileSha256=fingerprint(args.profile), elapsedClock=clock_name(), rateLimit=args.rate, window=args.window,
                  qualification='DHCP recovery only; this does not itself prove a cold boot or WAN forwarding')
    # Reuse the exact QEMU/CPU/RAM ownership fence without writing LabSession's
    # result.json beside other task evidence. Raw SSH responses stay in this
    # report, which contains no configuration values or credentials.
    class OwnedVM(LabSession):
        def save(self): save_json(output, self.report)
    vm = OwnedVM(profile, output.parent, report)
    start, host_ns = now(), os.stat('/proc/self/ns/net').st_ino
    locks = contextlib.ExitStack()
    def remote(command):
        result = subprocess.run(vm.ssh+[command], input=b'', check=True, capture_output=True, timeout=40)
        if result.stderr: raise RuntimeError('SSH diagnostic: '+result.stderr.decode(errors='replace'))
        return result.stdout.decode()
    def leases():
        values = remote('date +%s; if [ -f /tmp/dhcp.leases ]; then cat /tmp/dhcp.leases; fi').splitlines()
        return int(values[0]), '\n'.join(values[1:])
    config_command = r'find /etc/config -type f -exec sha256sum {} \; | sort'
    try:
        if lock_descriptor is None: locks.enter_context(target_lock(profile))
        else: verify_target_lock(profile, lock_descriptor)
        vm.ownership()
        report['board'] = json.loads(remote('ubus -t 15 call system board {}'))
        board = report['board']
        if not (board.get('hostname') == vm.hostname and 'QEMU' in board.get('model', '')
                and board.get('release', {}).get('target') == 'x86/64'
                and board['release'].get('version') == '25.12.5' and board['release'].get('revision') == 'r33051-f5dae5ece4'):
            raise ValueError('wrong reference VM/firmware')
        report['guestBootId'] = remote('cat /proc/sys/kernel/random/boot_id').strip()
        status = json.loads(remote('ubus -t 15 call network.interface.lan status {}'))
        addresses = status.get('ipv4-address', [])
        if status.get('up') is not True or len(addresses) != 1 or addresses[0]['address'] != '10.10.0.1':
            raise ValueError('reference LAN not ready')
        lan = ipaddress.ip_interface(str(addresses[0]['address'])+'/'+str(addresses[0]['mask']))
        report['lan'] = str(lan)
        bridge = pathlib.Path('/sys/class/net/bmr-lan')
        if not (bridge/'bridge').is_dir(): raise ValueError('isolated bridge missing')
        ports = [item.name for item in (bridge/'brif').iterdir()]
        if not ports or any(not name.startswith('bmr-') for name in ports): raise ValueError('unowned isolated bridge port')
        host_addresses = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'dev', 'bmr-lan'], timeout=15))
        if any(row.get('addr_info') for row in host_addresses): raise ValueError('host IPv4 address on test bridge')
        report['bridgePorts'] = ports
        report['configBefore'] = remote(config_command)
        server_time, lease_text = leases()
        if args.phase == 'capture':
            rows = verified_clients(saved, lan, report['guestBootId'], args.clients, active_leases(lease_text, server_time))
            report.update(wireReport=saved, serverTime=server_time, leaseText=lease_text)
            report['leaseBefore'] = lease_expirations(lease_text, rows, server_time)
        else:
            rows, report['leaseBefore'] = before_boot_clients(saved, lan, report['guestBootId'], server_time, report['configBefore'], args.clients)
            report['previousBootId'] = saved['guestBootId']
            report['currentLeasesBefore'] = lease_text
            report['alreadyPresentAfterBoot'] = check_current_leases(lease_text, rows, server_time)
        directory = vm.root/'work/transport-clients'
        identities = [inspect_client(row, lan, directory) for row in rows]
        if args.phase == 'renew':
            def checkpoint():
                save_json(output, report)
                print(json.dumps({'renewed': report['renewed'], 'requested': args.clients}), flush=True)
            exchange_renewals(rows, identities, lan, report, args.rate, args.window, checkpoint)
            server_time, lease_text = leases()
            report['serverTimeAfter'], report['currentLeasesAfter'] = server_time, lease_text
            report['leaseAfter'] = lease_expirations(lease_text, report['clients'], server_time)
            verify_extended(report['leaseBefore'], report['leaseAfter'], report['clients'])
            verified_clients({**report, 'complete': True}, lan, report['guestBootId'], args.clients, active_leases(lease_text, server_time))
        report['configUnchanged'] = report['configBefore'] == remote(config_command)
        report['bootUnchanged'] = report['guestBootId'] == remote('cat /proc/sys/kernel/random/boot_id').strip()
        report['inputUnchanged'] = fingerprint(source) == report['input']['sha256']
        report['sourceUnchanged'] = report['sourceSha256'] == source_hashes() and report['profileSha256'] == fingerprint(args.profile)
        report['namespaceRestored'] = os.stat('/proc/self/ns/net').st_ino == host_ns
        report['complete'] = all(report[k] is True for k in ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged', 'namespaceRestored'])
        if args.phase == 'renew': report['complete'] = report['complete'] and report['renewed'] == args.clients
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = type(error).__name__+': '+str(error)
    finally:
        locks.close()
        report['elapsedSeconds'] = now()-start; save_json(output, report)
    print(json.dumps({k: report.get(k) for k in ['case', 'complete', 'renewed', 'requested', 'error']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
