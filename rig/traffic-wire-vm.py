#!/usr/bin/env python3
"""Verify each wire client's NAT/WAN selection and returning ICMP on VM :2222.

Only the private PPPoE peer 10.64.0.1 is addressed. No host IPs, routes, firewall
rules or namespaces are installed. This is a functional test, not throughput.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import secrets
import select
import shlex
import socket
import struct
import subprocess
from elapsed_clock import now as elapsed_now, clock_name
from host_neighbors import NeighborWatch

from dhcp_wire import active_leases, verified_clients
from observe import ssh_args
from traffic_wire import arp_answer, echo_frame, echo_packet, matches_forwarding, wire_vlans, select_clients, retry_budget_exhausted
from resource_limits import read_limits, validate_limits, arp_overflows
from peer_state import read_peer_state


PEER = '10.64.0.1'


def isolated_bridge(name):
    bridge = pathlib.Path('/sys/class/net') / name
    if not (bridge / 'bridge').is_dir():
        raise RuntimeError('isolated bridge absent: ' + name)
    ports = [p.name for p in (bridge / 'brif').iterdir()]
    if not ports or any(not p.startswith('bmr-') for p in ports):
        raise RuntimeError('unowned bridge port: ' + name)
    addresses = json.loads(subprocess.check_output(['ip', '-j', 'addr', 'show', 'dev', name]))
    if any(a['family'] == 'inet' for row in addresses for a in row.get('addr_info', [])):
        raise RuntimeError('unexpected host IPv4 on ' + name)
    return ports


def capture(sock):
    data, ancillary, flags, _ = sock.recvmsg(65535, 256)
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise RuntimeError('truncated packet capture')
    vlan = None
    for level, kind, value in ancillary:
        if level == 263 and kind == 8 and len(value) >= 20:  # SOL_PACKET, PACKET_AUXDATA
            status, _, _, _, _, tci, _ = struct.unpack('=IIIHHHH', value[:20])
            if status & (1 << 4):  # TP_STATUS_VLAN_VALID; tag may be hardware-stripped
                vlan = tci
    return data, vlan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'wire-clients', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--clients', type=int, default=1)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--rate', type=int, default=40)
    parser.add_argument('--pool', help='select clients assigned to this exact current pool')
    parser.add_argument('--peer-work', help='owned rig work directory; defaults beside identity .secrets directory')
    args = parser.parse_args()
    if os.environ.get('RIG_TARGET') != 'vm' or os.environ.get('RIG_MODE') != 'maintenance':
        parser.error('requires isolated VM maintenance')
    if not 1 <= args.clients <= 5000 or not 1 <= args.rounds <= 5 or not 1 <= args.rate <= 50:
        parser.error('clients 1..5000; rounds 1..5; rate 1..50/s')
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    report = {'vm': 'QEMU scale rig', 'ssh': '127.0.0.1:2222', 'peer': PEER,
              'requested': args.clients, 'elapsedClock': clock_name(), 'rounds': args.rounds, 'rateLimit': args.rate,
              'kind': 'wire-client forwarding and actual PPPoE WAN capture',
              'complete': False, 'sent': 0, 'arpReplies': 0, 'clients': []}
    output = pathlib.Path(args.output)
    with output.open('x') as stream:
        stream.write('{}\n')
    def save():output.write_text(json.dumps(report,indent=2)+'\n')
    # Raw Ethernet clients do not create host network namespaces or gateway
    # neighbors. Still detect unrelated shared-host overflow during the test.
    neighbors=NeighborWatch(report,0,save)

    def remote(command):
        return subprocess.run(ssh + [command], input=b'', capture_output=True,
                              check=True, timeout=40).stdout.decode()

    def inventory(obj, method, field, **extra):
        rows, total = [], None
        for offset in range(0, 5000, 500):
            result = json.loads(remote('ubus call ' + obj + ' ' + method + ' ' +
                shlex.quote(json.dumps({'offset': offset, 'limit': 500, **extra}))))
            count = result.get('total')
            if (not isinstance(count, int) or not 1 <= count <= 5000
                    or (total is not None and count != total)
                    or (method == 'sessions' and (not result.get('read') or not result.get('complete')))):
                raise RuntimeError('incomplete or changing ' + field)
            total = count
            page = result.get(field, [])
            if len(page) != min(500, total - offset):
                raise RuntimeError('missing page in ' + field)
            rows.extend(page)
            if len(rows) == total:
                return rows
        raise RuntimeError('inventory exceeded page limit')

    try:
        board = json.loads(remote('ubus call system board'))
        if board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('not the isolated QEMU x86/64 router')
        report['board'] = board
        neighbors.start()
        report['bridgePorts'] = {name: isolated_bridge(name) for name in ['bmr-lan', 'bmr-wan']}
        status = json.loads(remote('ubus call network.interface.lan status'))
        addresses = status.get('ipv4-address', [])
        if not status.get('up') or len(addresses) != 1 or addresses[0]['address'] != '10.10.0.1' or status.get('l3_device') != 'br-lan':
            raise RuntimeError('unexpected isolated LAN')
        lan = ipaddress.ip_interface(f"{addresses[0]['address']}/{addresses[0]['mask']}")
        report['lan'] = str(lan)
        boot = remote('cat /proc/sys/kernel/random/boot_id').strip()
        report['guestBootId'] = boot
        report['kernelLimitsBefore'] = validate_limits(read_limits(remote), args.clients)
        report['arpOverflowsBefore'] = arp_overflows(remote('cat /proc/net/stat/arp_cache'))
        gateway_mac = remote('cat /sys/class/net/br-lan/address').strip().lower()
        proof_bytes = pathlib.Path(args.wire_clients).read_bytes()
        recorded = json.loads(proof_bytes)
        count = recorded.get('requested', 0)
        leases = active_leases(remote('cat /tmp/dhcp.leases'), int(remote('date +%s')))
        clients = verified_clients(recorded, lan, boot, count, leases)
        if args.clients > count:
            raise RuntimeError('not enough verified DHCP clients')
        report['dhcpEvidence'] = {'path': args.wire_clients, 'sha256': hashlib.sha256(proof_bytes).hexdigest()}
        report['sourceSha256'] = {name: hashlib.sha256(pathlib.Path(__file__).with_name(name).read_bytes()).hexdigest()
                                 for name in ['elapsed_clock.py', 'traffic-wire-vm.py', 'traffic_wire.py', 'dhcp_wire.py', 'resource_limits.py', 'peer_state.py', 'host_neighbors.py']}
        pool_info = json.loads(remote('ubus call bm.pppoe info'))
        pool_rows = pool_info.get('pools', [])
        pools = {row['id']: row for row in pool_rows}
        if not pools or len(pools) != len(pool_rows):
            raise RuntimeError('pool inventory is missing or duplicated')
        if args.pool is not None and args.pool not in pools:
            raise RuntimeError('selected pool does not exist')
        report['carrierPools'] = [{k: row.get(k) for k in ['id', 'carrier', 'carrier_mode', 'mac_mode']}
                                  for row in pool_rows]
        sessions = inventory('bm.pppoe', 'sessions', 'sessions')
        peer_work = args.peer_work or pathlib.Path(args.identity).resolve().parent.parent / 'work'
        peer_ips = [row['ip'] for row in sessions]
        report['peerBefore'] = read_peer_state(peer_ips, peer_work)
        assignments = inventory('bm.wanbind', 'assignments', 'assignments', instance='rig_clients')
        by_wan = {row['section']: row for row in sessions}
        by_ip = {row['ip']: row for row in assignments}
        if len(by_wan) != len(sessions) or len(by_ip) != len(assignments):
            raise RuntimeError('duplicate assignment or session identities')
        selected = select_clients(clients, by_ip, by_wan, args.clients, args.pool)
        report['clientSelection'] = {'pool': args.pool, 'verifiedClients': len(clients), 'selected': len(selected)}
        for index, row in enumerate(selected, 1):
            assigned = by_ip.get(row['ip'], {})
            session = by_wan.get(assigned.get('wan'), {})
            if (row['serverMac'] != gateway_mac or assigned.get('mac') != row['mac']
                    or assigned.get('wanStatus') != 'bound' or session.get('status') != 'up'
                    or assigned.get('wanIp') != session.get('ip')):
                raise RuntimeError('client not bound to a live WAN on the isolated eth2 carrier')
            report['clients'].append({'ip': row['ip'], 'mac': row['mac'], 'identity': index,
                'wan': assigned['wan'], 'wanIp': assigned['wanIp'], 'table': assigned['table'],
                'vlan': session['vlan'], 'device': session['device'],
                'wireVlans': wire_vlans(session, pools.get(session.get('pool'))), 'samples': []})
        by_client_ip = {row['ip']: row for row in report['clients']}
        nonce = secrets.token_bytes(16)
        probes = []
        for sequence in range(1, args.rounds + 1):
            for client in report['clients']:
                payload = b'BMR1' + nonce + struct.pack('!HH', client['identity'], sequence)
                sample = {'sequence': sequence, 'attempts': 0, 'lanReply': False, 'wanRequest': False}
                client['samples'].append(sample)
                probes.append({'client': client, 'sample': sample, 'payload': payload, 'due': 0})
        by_payload = {probe['payload']: probe for probe in probes}
        started = elapsed_now()
        deadline = started + len(probes) / args.rate * 4 + 30
        next_send, progress = started, -1
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as lan_sock, \
                socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as wan_sock:
            for sock, bridge in [(lan_sock, 'bmr-lan'), (wan_sock, 'bmr-wan')]:
                sock.bind((bridge, 0))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
                sock.setsockopt(263, 8, 1)
                # A bridge normally passes only host-addressed/broadcast frames
                # to its master socket. Our emulated clients use other MACs.
                # Socket membership is released automatically when it closes.
                membership = struct.pack('=IHH8s', socket.if_nametoindex(bridge), 1, 0, b'')
                sock.setsockopt(263, 1, membership)  # PACKET_ADD_MEMBERSHIP / MR_PROMISC
                sock.setblocking(False)
            while elapsed_now() < deadline:
                pending = [p for p in probes if not (p['sample']['lanReply'] and p['sample']['wanRequest'])]
                if not pending:
                    break
                done = len(probes) - len(pending)
                if done // 100 != progress:
                    progress = done // 100
                    print(json.dumps({'forwardedAndReturned': done, 'expected': len(probes)}), flush=True)
                now = elapsed_now()
                due = next((p for p in pending if p['due'] <= now and p['sample']['attempts'] < 4), None)
                if due and now >= next_send:
                    c, sample = due['client'], due['sample']
                    lan_sock.send(echo_frame(c['mac'], gateway_mac, c['ip'], PEER,
                                            c['identity'], sample['sequence'], due['payload']))
                    sample['attempts'] += 1
                    due['due'] = now + 3
                    next_send = now + 1 / args.rate
                    report['sent'] += 1
                readable, _, _ = select.select([lan_sock, wan_sock], [], [], 0.005)
                for sock in readable:
                    for _ in range(128):
                        try:
                            frame, tag = capture(sock)
                        except BlockingIOError:
                            break
                        if sock is lan_sock:
                            answer = arp_answer(frame, by_client_ip, str(lan.ip), gateway_mac)
                            if answer is not None:
                                lan_sock.send(answer)
                                report['arpReplies'] += 1
                        packet = echo_packet(frame, tag)
                        probe = by_payload.get(packet['payload']) if packet else None
                        if probe:
                            observed = probe['sample'].setdefault('observed', [])
                            item = {'surface': 'wan' if sock is wan_sock else 'lan',
                                    **{k: v for k, v in packet.items() if k != 'payload'}}
                            if item not in observed and len(observed) < 8:
                                observed.append(item)
                        if probe and matches_forwarding(packet, probe['client'], PEER, gateway_mac,
                                probe['payload'], probe['sample']['sequence'], wan=sock is wan_sock):
                            key = 'wanRequest' if sock is wan_sock else 'lanReply'
                            probe['sample'][key] = True
                            probe['sample'][key + 'Evidence'] = {k: v for k, v in packet.items() if k != 'payload'}
                # Consume ready frames before closing the last reply window.
                if retry_budget_exhausted(pending, elapsed_now()):
                    report['stopped'] = 'all pending probes exhausted attempts and final reply wait'
                    break
            report['captureStatistics'] = {}
            for sock, name in [(lan_sock, 'lan'), (wan_sock, 'wan')]:
                packets, drops = struct.unpack('=II', sock.getsockopt(263, 6, 8))
                report['captureStatistics'][name] = {'packets': packets, 'drops': drops}
        report['elapsedSeconds'] = elapsed_now() - started
        report['successfulProbes'] = sum(p['sample']['lanReply'] and p['sample']['wanRequest'] for p in probes)
        report['peerAfter'] = read_peer_state(peer_ips, peer_work)
        report['kernelLimitsAfter'] = read_limits(remote)
        report['arpOverflowsAfter'] = arp_overflows(remote('cat /proc/net/stat/arp_cache'))
        if report['kernelLimitsAfter'] != report['kernelLimitsBefore']:
            raise RuntimeError('kernel table limits changed during forwarding test')
        if report['arpOverflowsAfter'] != report['arpOverflowsBefore']:
            raise RuntimeError('ARP overflow counter changed during forwarding test')
        if report['successfulProbes'] != len(probes):
            raise RuntimeError('not every probe has both a correct PPPoE WAN capture and a returning LAN reply')
        after = {row['ip']: row for row in inventory('bm.wanbind', 'assignments', 'assignments', instance='rig_clients')}
        if any(any(after.get(c['ip'], {}).get(k) != c[k] for k in ['mac', 'wan', 'wanIp', 'table'])
               for c in report['clients']) or remote('cat /proc/sys/kernel/random/boot_id').strip() != boot:
            raise RuntimeError('binding or VM boot changed during forwarding test')
        report['complete'] = True
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report['error'] = str(error)
    finally:
        host_ok=neighbors.finish()
        report['complete']=report['complete'] and host_ok
        save()
        print(json.dumps({k: report.get(k) for k in ['vm', 'ssh', 'complete', 'successfulProbes', 'sent', 'error']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
