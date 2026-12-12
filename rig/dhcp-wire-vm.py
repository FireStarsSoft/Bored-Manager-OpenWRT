#!/usr/bin/env python3
"""Acquire real DHCP leases for emulated MACs over only the isolated VM LAN.

One AF_PACKET socket, no host UDP sockets/namespaces/IP assignments. ACKs are
matched to offers and then to the VM's real lease file. This does not prove
independent client stacks, forwarding or PPPoE connectivity.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import secrets
import select
import socket
import struct
import subprocess
from elapsed_clock import now as elapsed_now, clock_name

from dhcp_wire import accepted, active_leases, client_frame, offered_address, reply, restart_after_nak, resumable_acks, verify_topology_acks
from dhcp_boot import cached_boot_clients, check_current_leases, reacquire_clients, expected_address_hints
from dhcp_renew import lease_expirations
from observe import ssh_args
from load_topology import load_plan


def main(argv=None, *, upgrade_owner=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--identity', required=True)
    parser.add_argument('--known-hosts', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--clients', type=int, default=1)
    parser.add_argument('--rate', type=int, default=40)
    parser.add_argument('--window', type=int, default=4)
    parser.add_argument('--resume', help='reuse still-active ACKs from an earlier report on this VM boot')
    parser.add_argument('--cached-addresses', help='pinned historical before-boot capture; request its IPs via fresh DISCOVER/REQUEST')
    parser.add_argument('--cached-addresses-sha256')
    parser.add_argument('--wait-expected-cached-offer', action='store_true', help='explicit 1000-client cached recovery; wait for the expected OFFER within existing retry/deadline bounds')
    parser.add_argument('--reacquire-addresses', help='closed same-boot renewal proof; expired IPs are hints for 1000 fresh handshakes')
    parser.add_argument('--reacquire-addresses-sha256')
    parser.add_argument('--expected-addresses', help='Old same-boot1000 identities as hints only; require fresh ACKs at the identical IPs')
    parser.add_argument('--expected-addresses-sha256')
    parser.add_argument('--topology', help='exact topology-plan.py output for a separate VLAN LAN')
    parser.add_argument('--lan-name', help='explicit LAN in that topology; required with --topology')
    args = parser.parse_args(argv)
    upgrade=None
    if upgrade_owner is not None:
        from upgrade_fixture import validate_environment,topology_plan,environment_sha
        upgrade=validate_environment(upgrade_owner.environment)
        if (args.clients!=2 or args.window!=1 or any((args.topology,args.lan_name,args.resume,
                args.cached_addresses,args.cached_addresses_sha256,args.reacquire_addresses,
                args.reacquire_addresses_sha256,args.wait_expected_cached_offer,args.expected_addresses,args.expected_addresses_sha256))):
            parser.error('owned upgrade DHCP requires exactly two fresh clients, window1 and no other modes')
        upgrade_owner.guard()
    if upgrade is None and (os.environ.get('RIG_TARGET') != 'vm' or os.environ.get('RIG_MODE') != 'maintenance'):
        parser.error('requires isolated VM maintenance')
    if upgrade is not None and (args.identity!=upgrade_owner.profile['identity'] or args.known_hosts!=upgrade_owner.profile['knownHosts']):
        parser.error('owned upgrade credentials must match the enclosing guarded transaction')
    if not 1 <= args.clients <= 5000 or not 1 <= args.rate <= 50 or not 1 <= args.window <= 8:
        parser.error('clients 1..5000; packet rate 1..50/s; acquisition window 1..8')
    if bool(args.topology) != bool(args.lan_name): parser.error('--topology and --lan-name required together')
    expected = None
    if (args.expected_addresses is not None or args.expected_addresses_sha256 is not None) and (
            not args.expected_addresses or not args.expected_addresses_sha256):
        parser.error('--expected-addresses requires its pinned SHA-256')
    if args.expected_addresses:
        if (args.clients != 1000 or any((args.resume,args.topology,args.lan_name,args.cached_addresses,
                args.cached_addresses_sha256,args.wait_expected_cached_offer,args.reacquire_addresses,args.reacquire_addresses_sha256))
                or not re.fullmatch('[0-9a-f]{64}',args.expected_addresses_sha256)):
            parser.error('expected-address acquisition requires pinned original-LAN1000 and no other modes')
        with pathlib.Path(args.expected_addresses).open('rb') as stream:body=stream.read((4<<20)+1)
        if len(body)>4<<20 or hashlib.sha256(body).hexdigest()!=args.expected_addresses_sha256:
            parser.error('expected-address hint hash or size differs')
        expected = json.loads(body)
        if not isinstance(expected,dict):parser.error('expected-address hints must be an object')
    cached = None
    reacquire = None
    if args.wait_expected_cached_offer and (not args.cached_addresses or not args.cached_addresses_sha256
            or args.clients != 1000 or args.resume or args.topology or args.reacquire_addresses
            or args.reacquire_addresses_sha256):
        parser.error('--wait-expected-cached-offer requires pinned cached fresh acquisition of exactly 1000 clients')
    if bool(args.reacquire_addresses) != bool(args.reacquire_addresses_sha256):
        parser.error('--reacquire-addresses requires its pinned SHA-256')
    if args.reacquire_addresses:
        if args.resume or args.cached_addresses or args.cached_addresses_sha256 or args.topology or args.clients != 1000:
            parser.error('reacquisition is a fresh original-LAN run of exactly 1000 clients; modes cannot overlap')
        body = pathlib.Path(args.reacquire_addresses).read_bytes()
        if hashlib.sha256(body).hexdigest() != args.reacquire_addresses_sha256:
            parser.error('historical renewal hash differs')
        reacquire = json.loads(body)
        if not isinstance(reacquire, dict): parser.error('historical renewal must be an object')
    if bool(args.cached_addresses) != bool(args.cached_addresses_sha256):
        parser.error('--cached-addresses requires its pinned SHA-256')
    if args.cached_addresses:
        if args.resume or args.topology or args.clients > 1000:
            parser.error('cached acquisition is a fresh original-LAN run of at most 1000 clients')
        body = pathlib.Path(args.cached_addresses).read_bytes()
        if hashlib.sha256(body).hexdigest() != args.cached_addresses_sha256:
            parser.error('historical capture hash differs')
        cached = json.loads(body)
        if not isinstance(cached, dict): parser.error('historical capture must be an object')
    definition = None
    bridge_name, lan_name, lease_file, gateway = 'bmr-lan', 'lan', '/tmp/dhcp.leases', '10.10.0.1'
    if upgrade is not None:
        definition=topology_plan(upgrade)['lans'][0]
        bridge_name,lan_name,lease_file,gateway=(definition[k] for k in ('bridge','name','leaseFile','gateway'))
    if args.topology:
        plan = load_plan(args.topology)
        matches = [lan for lan in plan['lans'] if lan['name'] == args.lan_name]
        if len(matches) != 1 or matches[0]['dhcpClients'] != args.clients or not matches[0]['dhcpClients']:
            parser.error('exact nonempty DHCP client count and declared LAN required')
        definition = matches[0]
        bridge_name, lan_name, lease_file, gateway = (definition[k] for k in ['bridge','name','leaseFile','gateway'])
    ssh = ssh_args('vm', '127.0.0.1', 2222 if upgrade is None else 2223, args.identity, args.known_hosts)
    def remote(command):
        if upgrade_owner is not None:return upgrade_owner.remote(command)
        result = subprocess.run(ssh + [command], input=b'', capture_output=True, check=True, timeout=40)
        if expected is not None and (result.stderr or len(result.stdout)>2<<20):
            raise ValueError('expected-address remote read is unread or oversized')
        return result.stdout.decode()
    source_names = ['dhcp-wire-vm.py', 'dhcp_wire.py', 'dhcp_boot.py', 'dhcp_renew.py',
                    'elapsed_clock.py', 'load_topology.py', 'transport_clients.py', 'observe.py',
                    'bm-test.py', 'rig_cases.py', 'rig_runner.py']
    def hashes():
        return {name: hashlib.sha256(pathlib.Path(__file__).with_name(name).read_bytes()).hexdigest()
                for name in source_names}
    strict_hints = expected is not None or reacquire is not None or args.wait_expected_cached_offer
    report = {'vm': 'bm-scale-s500' if strict_hints else 'QEMU scale rig', 'ssh': '127.0.0.1:2222', 'complete': False,
              'kind': 'DHCP wire emulation; not independent network stacks',
              'requested': args.clients, 'elapsedClock': clock_name(), 'rateLimit': args.rate, 'window':args.window,
              'sent': 0, 'clients': [], 'naks': [], 'rejectedOffers': [], 'reusedAcknowledged': 0,
              'sourceSha256': hashes()}
    if upgrade is not None:
        report.update(vm=upgrade['name'],ssh='127.0.0.1:2223',environmentSha256=environment_sha(upgrade))
    if definition and upgrade is None:
        report['topology'] = dict(path=str(pathlib.Path(args.topology).resolve()),
            sha256=hashlib.sha256(pathlib.Path(args.topology).read_bytes()).hexdigest(), lan=lan_name, bridge=bridge_name)
    output = pathlib.Path(args.output)
    with output.open('x') as stream:
        stream.write('{}\n')  # reserve evidence before any packets
    clients = []
    journal = None; journal_bytes = 0; journal_events = 0; sock = None
    journal_digest = hashlib.sha256()
    if expected is not None:
        from rig_runner import save_json
        journal_path = output.with_suffix('.journal.jsonl')
        journal = journal_path.open('xb')
        report['expectedAddresses'] = dict(path=str(pathlib.Path(args.expected_addresses).resolve()),
            sha256=args.expected_addresses_sha256, scope='expected IP hints only; no old ACK/lease authority')
        report['fixtureUnchanged'] = False
    def event(phase, **values):
        nonlocal journal_bytes,journal_events
        if journal is None:return
        row = dict(sequence=journal_events,phase=phase,**values)
        body = (json.dumps(row,separators=(',',':'),allow_nan=False)+'\n').encode()
        if len(body)>2048 or journal_bytes+len(body)>4*1024**2-4096 or journal_events>=18000:
            raise ValueError('expected-address durable journal cap')
        journal.write(body);journal.flush();os.fsync(journal.fileno())
        journal_digest.update(body)
        journal_bytes+=len(body);journal_events+=1
    def fixture_snapshot(rows,lan):
        from types import SimpleNamespace
        from transport_clients import ReadyRetirementIO, existing_client
        directory=pathlib.Path(args.identity).resolve().parent.parent/'work/transport-clients'
        reader=SimpleNamespace(directory=directory,marker_body=ReadyRetirementIO.marker_body)
        reader.root_stamp=lambda:ReadyRetirementIO.root_stamp(reader)
        opening=reader.root_stamp();markers,pins=ReadyRetirementIO.markers(reader)
        identities=[];namespaces=[]
        for row in rows:
            identity=existing_client(row,lan,directory);identities.append(identity)
            s=(pathlib.Path('/var/run/netns')/identity['namespace']).lstat()
            namespaces.append([s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid])
        if reader.root_stamp()!=opening or ReadyRetirementIO.markers(reader)!=(markers,pins):
            raise ValueError('expected-address fixture changed during census')
        return dict(root=opening,markers=pins,namespaces=namespaces,identities=identities)
    def lease_source():
        service=json.loads(remote("ubus -t 5 call service list '{\"name\":\"dnsmasq\",\"verbose\":true}'"))
        if not isinstance(service,dict) or not isinstance(service.get('dnsmasq'),dict):
            raise ValueError('expected-address dnsmasq service read is invalid')
        instances=service['dnsmasq'].get('instances',{})
        if not isinstance(instances,dict) or len(instances)!=1:
            raise ValueError('expected-address requires one readable dnsmasq instance')
        name,one=next(iter(instances.items()))
        if not isinstance(one,dict):raise ValueError('expected-address dnsmasq instance is invalid')
        cmd=one.get('command',[])
        if (one.get('running') is not True or type(one.get('pid')) is not int or one['pid']<=0
                or not isinstance(cmd,list) or not cmd or cmd[0]!='/usr/sbin/dnsmasq' or cmd.count('-C')!=1
                or cmd.index('-C')+1>=len(cmd)):
            raise ValueError('expected-address dnsmasq state is unread')
        path=cmd[cmd.index('-C')+1]
        if not isinstance(path,str) or not re.fullmatch(r'/var/etc/dnsmasq\.conf\.[A-Za-z0-9_]+',path):
            raise ValueError('expected-address generated lease source is unknown')
        config=remote('cat '+path)
        if len(config.encode())>1<<20:raise ValueError('expected-address generated config cap')
        if [l.strip() for l in config.splitlines() if l.strip().startswith('dhcp-leasefile=')]!=['dhcp-leasefile='+lease_file]:
            raise ValueError('expected-address configured lease source differs')
        return dict(instance=name,pid=one['pid'],command=cmd,path=path,config=config,leaseFile=lease_file)
    start = elapsed_now()
    try:
        board = json.loads(remote('ubus call system board'))
        if board.get('hostname') != ('bm-scale-s500' if upgrade is None else upgrade['name']) or board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('not the isolated QEMU x86/64 router')
        report['board'] = board
        status = json.loads(remote('ubus call network.interface.'+lan_name+' status'))
        addresses = status.get('ipv4-address', [])
        if status.get('up') is not True or len(addresses) != 1 or addresses[0]['address'] != gateway:
            raise RuntimeError('unexpected isolated LAN')
        lan = ipaddress.ip_interface(f"{addresses[0]['address']}/{addresses[0]['mask']}")
        report['lan'] = str(lan)
        if args.clients + 100 >= lan.network.num_addresses - 1:
            raise RuntimeError('requested clients do not fit the current LAN')
        bridge = pathlib.Path('/sys/class/net')/bridge_name
        if not (bridge / 'bridge').is_dir():
            raise RuntimeError('isolated LAN bridge absent: '+bridge_name)
        ports = [p.name for p in (bridge / 'brif').iterdir()]
        prefix='bmr-' if upgrade is None else 'bmr241'
        if not ports or any(not name.startswith(prefix) for name in ports):
            raise RuntimeError('bridge includes an unowned port')
        host = json.loads(subprocess.check_output(['ip', '-j', 'addr', 'show', 'dev', bridge_name]))
        if any(a['family'] == 'inet' for item in host for a in item.get('addr_info', [])):
            raise RuntimeError('test bridge unexpectedly has a host IPv4 address')
        report['bridgePorts'] = ports
        report['guestBootId'] = remote('cat /proc/sys/kernel/random/boot_id').strip()
        inherited, old_transactions = {}, set()
        cached_by_mac = {}
        if strict_hints:
            device = status.get('l3_device')
            if not isinstance(device, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', device):
                raise ValueError('current LAN server device is unread')
            server_mac = remote('cat /sys/class/net/'+device+'/address').strip()
            if (not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', server_mac)
                    or int(server_mac[:2], 16) & 1 or server_mac == '00:00:00:00:00:00'):
                raise ValueError('current DHCP server MAC is invalid')
        if expected is not None:
            config=remote(r'find /etc/config -type f -exec sha256sum {} \; | sort')
            now=int(remote('date +%s'))
            rows,old_transactions=expected_address_hints(expected,lan,report['guestBootId'],args.clients,server_mac)
            report['leaseSourceBefore']=lease_source()
            report['leaseTextBefore']=remote('cat '+lease_file)
            check_current_leases(report['leaseTextBefore'],rows,now)
            report['fixtureOpening']=fixture_snapshot(rows,lan)
            cached_by_mac={r['mac']:r for r in rows}
            report.update(configBefore=config,serverTimeBefore=now,serverMac=server_mac,
                          configUnchanged=False,bootUnchanged=False,inputUnchanged=False,sourceUnchanged=False)
            event('all1000-prepacket-admitted',count=len(rows))
            save_json(output,report)
        if reacquire is not None:
            config = remote(r'find /etc/config -type f -exec sha256sum {} \; | sort')
            now = int(remote('date +%s'))
            rows, expiry, old_transactions = reacquire_clients(reacquire, lan, report['guestBootId'], now,
                                                               config, args.clients, server_mac)
            report['leaseTextBefore'] = remote('cat '+lease_file)
            check_current_leases(report['leaseTextBefore'], rows, now)
            cached_by_mac = {row['mac']: row for row in rows}
            report['reacquireAddresses'] = dict(path=str(pathlib.Path(args.reacquire_addresses).resolve()),
                sha256=args.reacquire_addresses_sha256, expiredHistoricalLeases=len(expiry),
                scope='expired address hints only; no historical ACKs reused')
            report.update(configBefore=config, serverTimeBefore=now, serverMac=server_mac,
                          configUnchanged=False, bootUnchanged=False, inputUnchanged=False, sourceUnchanged=False)
        if cached is not None:
            config = remote(r'find /etc/config -type f -exec sha256sum {} \; | sort')
            now = int(remote('date +%s'))
            rows, expiry = cached_boot_clients(cached, lan, report['guestBootId'], now, config, args.clients)
            lease_before = remote('cat '+lease_file)
            check_current_leases(lease_before, rows, now)
            cached_by_mac = {row['mac']: row for row in rows}
            old_transactions = {row['xid'] for row in rows}
            report['cachedAddresses'] = dict(path=str(pathlib.Path(args.cached_addresses).resolve()),
                sha256=args.cached_addresses_sha256, expiredHistoricalLeases=sum(value <= now for value in expiry.values()),
                scope='address hints only; all ACKs must be newly received on the current boot')
            report['configBefore'] = config
            if args.wait_expected_cached_offer:
                if any(row['serverMac'] != server_mac for row in rows):
                    raise ValueError('cached proof has a different DHCP server MAC')
                for row in rows:
                    if 'previousXid' in row:
                        previous = row['previousXid']
                        if type(previous) is not int or not 0 <= previous <= 0xffffffff:
                            raise ValueError('cached historical previous transaction is invalid')
                        old_transactions.add(previous)
                report['cachedAddresses']['waitExpectedOffer'] = True
                report.update(leaseTextBefore=lease_before, serverTimeBefore=now, serverMac=server_mac,
                              configUnchanged=False, bootUnchanged=False, inputUnchanged=False, sourceUnchanged=False)
        if args.resume:
            resume_path = pathlib.Path(args.resume)
            raw = resume_path.read_bytes()
            previous = json.loads(raw)
            leases = active_leases(remote('cat '+lease_file), int(remote('date +%s')))
            rows = resumable_acks(previous, lan, report['guestBootId'], args.clients, leases,
                                  definition['clients'] if definition else None)
            inherited = {row['mac']: row for row in rows}
            old_transactions = {row['xid'] for row in previous['clients']}
            report['reusedAcknowledged'] = len(rows)
            report['resume'] = {'source': str(resume_path.resolve()),
                                'sha256': hashlib.sha256(raw).hexdigest(),
                                'previousComplete': previous['complete'],
                                'previousElapsedSeconds': previous.get('elapsedSeconds'),
                                'scope': 'acquisition across runs; elapsedSeconds covers only this run'}
        for attempt in range(8):
            nonce = secrets.randbits(32)
            if not any(((nonce + i) & 0xffffffff) in old_transactions for i in range(1, args.clients + 1)):
                break
        else:
            raise RuntimeError('could not allocate fresh DHCP transactions')
        for i in range(1, args.clients + 1):
            one = definition['clients'][i-1] if definition else None
            mac = bytes.fromhex(one['mac'].replace(':','')) if one else bytes([2, 66, 57, 0, i // 256, i % 256])
            if mac.hex(':') in inherited:
                clients.append({**inherited[mac.hex(':')], 'mac': mac})
                continue
            clients.append({'mac': mac,
                            'xid': (nonce + i) & 0xffffffff, 'hostname': one['hostname'] if one else f'bmr-wire{i:04d}',
                            'state': 'pending', 'due': 0, 'tries': 0})
            if cached_by_mac:
                clients[-1]['preferred'] = cached_by_mac[mac.hex(':')]['ip']
        by_xid = {c['xid']: c for c in clients}
        used_xids = set(by_xid) | old_transactions
        start = elapsed_now()
        # dnsmasq may probe each newly offered address before replying. Do not
        # flood its queue or mistake this deliberate delay for a broken client.
        deadline = start + max(60, args.clients * 3 + 60)
        next_send = start
        progress = -1
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sock:
            sock.bind((bridge_name, 0))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
            sock.setblocking(False)
            while any(c['state'] != 'bound' for c in clients) and elapsed_now() < deadline:
                now = elapsed_now()
                active = sum(c['state'] in ('discover','request') for c in clients)
                for client in clients:
                    if active >= args.window:
                        break
                    if client['state'] == 'pending':
                        client['state'] = 'discover'
                        active += 1
                bound = sum(c['state'] == 'bound' for c in clients)
                if bound // 10 != progress:
                    progress = bound // 10
                    print(json.dumps({'acknowledged':bound,'requested':args.clients,
                                      'elapsedSeconds':round(now-start,1)}),flush=True)
                due = next((c for c in clients if c['state'] in ('discover','request') and c['due'] <= now), None)
                if due and now >= next_send:
                    if due['tries'] >= 8:
                        raise RuntimeError(f"DHCP retry budget exhausted for {due['hostname']}")
                    request = due['state'] == 'request'
                    event('send-intent',mac=due['mac'].hex(':'),xid=due['xid'],state=due['state'],expected=due.get('preferred'))
                    sock.send(client_frame(due['mac'], due['xid'], due['hostname'],
                                           due.get('offer') if request else None,
                                           str(lan.ip) if request else None,
                                           preferred=due.get('preferred') if not request else None))
                    due['tries'] += 1
                    due['due'] = now + 3
                    next_send = now + 1 / args.rate
                    report['sent'] += 1
                ready, _, _ = select.select([sock], [], [], min(0.02, 1 / args.rate))
                if not ready:
                    continue
                answer = reply(sock.recv(65535))
                client = by_xid.get(answer['xid']) if answer else None
                if not client or answer['mac'] != client['mac']:
                    continue
                if expected is not None and answer['kind']==6:
                    if (client['state']!='request' or answer['server']!=str(lan.ip)
                            or answer['sourceMac']!=report['serverMac']):
                        continue
                    report['naks'].append(dict(mac=client['mac'].hex(':'),xid=client['xid'],offered=client.get('offer')))
                    event('refusal',reason='matching-NAK',mac=client['mac'].hex(':'),xid=client['xid'])
                    raise ValueError('expected-address acquisition stops on first matching NAK')
                if answer['server'] != str(lan.ip):
                    if args.wait_expected_cached_offer or expected is not None:
                        event('refusal',reason='different-server-IP',mac=client['mac'].hex(':'),xid=client['xid'])
                        raise ValueError('address-hint response has a different DHCP server IP')
                    continue
                if strict_hints and answer['sourceMac'] != report['serverMac']:
                    raise ValueError('address-hint response has a different DHCP server MAC')
                if expected is not None:
                    if answer['kind'] in (2,5) and answer['ip']!=client['preferred']:
                        event('refusal',reason='alternate-IP',kind=answer['kind'],mac=client['mac'].hex(':'),
                              xid=client['xid'],offered=answer['ip'],expected=client['preferred'])
                        raise ValueError('expected-address acquisition refuses alternate OFFER/ACK address')
                if answer['kind'] == 2 and client['state'] == 'discover':
                    if strict_hints and answer['ip'] != client['preferred']:
                        address = ipaddress.IPv4Address(answer['ip'])
                        if address not in lan.network or address in (lan.ip, lan.network.network_address, lan.network.broadcast_address):
                            raise ValueError('DHCP offer is outside the usable isolated LAN')
                        if len(report['rejectedOffers']) >= args.clients * 8:
                            raise RuntimeError('rejected DHCP offer evidence exceeds retry bound')
                        report['rejectedOffers'].append(dict(mac=client['mac'].hex(':'), xid=client['xid'],
                            offered=answer['ip'], expected=client['preferred'], serverMac=answer['sourceMac'],
                            elapsedSeconds=elapsed_now()-start))
                        # An unsuitable OFFER is never selected or acknowledged.
                        # Keep waiting for the expected IP within the original
                        # retry/deadline; historical ACKs still cannot count.
                        continue
                    offered = offered_address(answer, client, lan)
                    if offered is not None:
                        client.update(state='request', offer=offered, due=0, tries=0)
                elif accepted(answer, client, lan):
                    client.update(state='bound', ip=answer['ip'], serverMac=answer['sourceMac'],
                                  leaseSeconds=struct.unpack('!I', answer['options'][51])[0])
                    event('new-ACK',mac=client['mac'].hex(':'),xid=client['xid'],ip=client['ip'],leaseSeconds=client['leaseSeconds'],serverMac=client['serverMac'])
                elif answer['kind'] == 6 and client['state'] == 'request':
                    report['naks'].append({'mac':client['mac'].hex(':'), 'xid':client['xid'],
                        'offered':client.get('offer'), 'elapsedSeconds':elapsed_now()-start,
                        'message':answer['options'].get(56,b'').decode(errors='replace')})
                    previous_xid = client['xid']
                    next_xid = secrets.randbits(32)
                    while next_xid in used_xids:
                        next_xid = secrets.randbits(32)
                    delay = 1 + secrets.randbelow(9001) / 1000
                    if restart_after_nak(answer,client,lan,next_xid,elapsed_now(),delay):
                        used_xids.add(next_xid)
                        del by_xid[previous_xid]
                        by_xid[next_xid] = client
        report['elapsedSeconds'] = elapsed_now() - start
        if any(c['state'] != 'bound' for c in clients):
            raise RuntimeError('not every client completed its DHCP handshake')
        ips = {c['ip'] for c in clients}
        if len(ips) != args.clients:
            raise RuntimeError('DHCP assigned duplicate addresses')
        lease_text = remote('cat '+lease_file)
        server_now = int(remote('date +%s'))
        leases = active_leases(lease_text, server_now)
        if not all((c['mac'].hex(':'), c['ip']) in leases for c in clients):
            raise RuntimeError('ACK identities are missing from the real active lease file')
        if remote('cat /proc/sys/kernel/random/boot_id').strip() != report['guestBootId']:
            raise RuntimeError('guest rebooted during acquisition')
        if cached is not None:
            if any(c['ip'] != c['preferred'] for c in clients):
                raise RuntimeError('not every cached address was reacquired')
            if (hashlib.sha256(pathlib.Path(args.cached_addresses).read_bytes()).hexdigest() != args.cached_addresses_sha256
                    or remote(r'find /etc/config -type f -exec sha256sum {} \; | sort') != report['configBefore']):
                raise RuntimeError('cached input or configuration changed')
            report['cachedAddresses']['reacquired'] = len(clients)
        if strict_hints:
            if any(c['ip'] != c['preferred'] or c['xid'] in old_transactions for c in clients):
                raise RuntimeError('reacquisition did not obtain all expected addresses with fresh transactions')
            rows = [{**c, 'mac': c['mac'].hex(':')} for c in clients]
            report['leaseAfter'] = lease_expirations(lease_text, rows, server_now)
            report.update(leaseTextAfter=lease_text, serverTimeAfter=server_now)
            report['configUnchanged'] = remote(r'find /etc/config -type f -exec sha256sum {} \; | sort') == report['configBefore']
            report['bootUnchanged'] = remote('cat /proc/sys/kernel/random/boot_id').strip() == report['guestBootId']
            input_path = args.expected_addresses if expected is not None else args.reacquire_addresses if reacquire is not None else args.cached_addresses
            input_pin = args.expected_addresses_sha256 if expected is not None else args.reacquire_addresses_sha256 if reacquire is not None else args.cached_addresses_sha256
            report['inputUnchanged'] = hashlib.sha256(pathlib.Path(input_path).read_bytes()).hexdigest() == input_pin
            report['sourceUnchanged'] = hashes() == report['sourceSha256']
            if (server_now < report['serverTimeBefore'] or not all(report[key] is True for key in
                    ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged'])
                    or remote('cat /sys/class/net/'+device+'/address').strip() != report['serverMac']):
                raise RuntimeError('reacquisition input/configuration/boot/source/server/time changed')
            if reacquire is not None:
                report['reacquireAddresses']['reacquired'] = len(clients)
        if expected is not None:
            report['leaseSourceUnchanged']=lease_source()==report['leaseSourceBefore']
            report['fixtureUnchanged']=fixture_snapshot(rows,lan)==report['fixtureOpening']
            if not report['leaseSourceUnchanged'] or not report['fixtureUnchanged']:
                raise RuntimeError('expected-address lease source or retained fixture changed')
            report['expectedAddresses']['newlyAcquired']=len(clients)
        if definition and upgrade is None:
            verify_topology_acks(clients,definition)
            if hashlib.sha256(pathlib.Path(args.topology).read_bytes()).hexdigest()!=report['topology']['sha256']:
                raise RuntimeError('topology source changed')
        if upgrade is not None:
            verify_topology_acks(clients,definition,upgrade_fixture=upgrade)
            upgrade_owner.guard()
            if hashes()!=report['sourceSha256']:raise RuntimeError('upgrade DHCP source changed')
            report['sourceUnchanged']=True
        report['complete'] = True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report['error'] = str(error)
        event('stopped',reason=type(error).__name__+': '+str(error))
    finally:
        report['elapsedSeconds'] = elapsed_now() - start
        report['nakCount'] = len(report['naks'])
        report['clients'] = [{**c, 'mac': c['mac'].hex(':')} for c in clients]
        report['acknowledged'] = sum(c['state'] == 'bound' for c in clients)
        report['newAcknowledged'] = max(0, report['acknowledged'] - report['reusedAcknowledged'])
        if expected is not None:
            report['rawSocketClosed']=sock is None or sock.fileno()==-1
            if not report['complete'] and report['sent']:
                try:
                    report['leaseTextAtStop']=remote('cat '+lease_file)
                    report['serverTimeAtStop']=int(remote('date +%s'))
                    report['leaseStopObservationComplete']=True
                except Exception as error:
                    report['leaseStopObservationComplete']=False
                    report['leaseStopObservationError']=type(error).__name__+': '+str(error)
            if journal is not None:
                journal.flush();os.fsync(journal.fileno());journal.close()
                body=journal_path.read_bytes()
                if len(body)!=journal_bytes or hashlib.sha256(body).digest()!=journal_digest.digest():
                    report.update(complete=False,error='durable journal closing drift')
                report['journal']=dict(path=str(journal_path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),events=journal_events,closed=True)
            if not report['rawSocketClosed']:report.update(complete=False,error='owned raw socket closure unproved')
            save_json(output,report)
        else:
            output.write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps({k: report.get(k) for k in ['vm', 'ssh', 'complete', 'acknowledged', 'reusedAcknowledged', 'newAcknowledged', 'sent', 'nakCount', 'error']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
