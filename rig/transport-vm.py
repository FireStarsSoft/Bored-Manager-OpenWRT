#!/usr/bin/env python3
"""Verify each client TCP/UDP flow reaches its expected WAN on VM :2222.

Clients use Linux sockets in owned namespaces with their verified DHCP IP/MAC.
The echo service binds only the isolated PPP peer address. Its actual socket
source addresses provide an independent NAT/WAN oracle. Keep the namespaces
for repeated measurements; their ownership inventory is stored in rig work.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import pathlib
import secrets
import shlex
import socket
import subprocess
import threading

from dhcp_wire import active_leases, verified_clients
from elapsed_clock import now, clock_name
from elapsed_clock import snapshot
from host_neighbors import NeighborWatch
from observe import ssh_args
from peer_state import read_peer_state
from resource_limits import read_limits, validate_limits, arp_overflows
from transport_clients import ensure_client, existing_client

GUEST_RESPONSE_BYTES = 1024**2
GUEST_ARTIFACT_BYTES = 2*1024**2
GUEST_TOTAL_BYTES = 4*1024**2
GUEST_RESPONSES = 32
GUEST_CAPTURE = {('bm.pppoe','sessions'), ('bm.wanbind','info'), ('network.interface.lan','status')}


class GuestEvidence:
    """Best-effort copies of existing RPC results; never a readiness oracle."""
    def __init__(self,output,report):
        self.output,self.report = pathlib.Path(output),report
        self.state = report['guestEvidence'] = dict(schema=1,acceptance=False,complete=True,
            attempted=0,saved=0,bytes=0,reservedBytes=0,errors=[],responses=[],
            limits=dict(responseBytes=GUEST_RESPONSE_BYTES,artifactBytes=GUEST_ARTIFACT_BYTES,
                        totalBytes=GUEST_TOTAL_BYTES,responses=GUEST_RESPONSES),
            scope='existing guest RPC responses only; read/page completeness is not WAN readiness')

    def failure(self,failure,file=None):
        self.state['complete']=False
        if len(self.state['errors'])<GUEST_RESPONSES:
            self.state['errors'].append(dict(file=file,error=type(failure).__name__+': '+str(failure)[:1024]))

    def retain(self,obj,method,payload,raw,reply,error,started,finished):
        state=self.state;state['attempted']+=1
        path=self.output.with_name(self.output.stem+'-guest-'+str(state['attempted'])+'.json')
        try:
            if state['attempted']>GUEST_RESPONSES:raise ValueError('guest evidence response count exceeded')
            data=None if raw is None else raw if isinstance(raw,bytes) else raw.encode('utf-8')
            def content(data):
                return base64.b64encode(data).decode('ascii') if isinstance(raw,bytes) else data.decode('utf-8',errors='replace')
            complete=data is not None and error is None and started is not None and finished is not None and len(data)<=GUEST_RESPONSE_BYTES
            record=dict(schema=1,acceptance=False,complete=complete,object=obj,method=method,
                request=payload,started=started,finished=finished,sourceSha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                responseBytes=None if data is None else len(data),
                responseSha256=None if data is None else hashlib.sha256(data).hexdigest(),
                raw=None if data is None else content(data if len(data)<=GUEST_RESPONSE_BYTES else data[:4096]),
                responseEncoding='base64' if isinstance(raw,bytes) else 'utf8',
                truncated=data is not None and len(data)>GUEST_RESPONSE_BYTES,
                decoded=data is not None and error is None,error=None if error is None else type(error).__name__+': '+str(error)[:1024],
                page={k:reply[k] for k in ['offset','limit','total','filtered','filteredCount','read','complete','capped','truncated','blind','auditing'] if isinstance(reply,dict) and k in reply})
            encode=lambda:(json.dumps(record,ensure_ascii=False,allow_nan=False,separators=(',',':'))+'\n').encode()
            body=encode()
            if len(body)>GUEST_ARTIFACT_BYTES or state['reservedBytes']+len(body)>GUEST_TOTAL_BYTES:
                record.update(complete=False,truncated=data is not None,raw=None if data is None else content(data[:4096]))
                body=encode()
            if len(body)>GUEST_ARTIFACT_BYTES or state['reservedBytes']+len(body)>GUEST_TOTAL_BYTES:
                raise ValueError('guest evidence byte ceiling exceeded')
            # Reserve before opening: partial writes/fsync failures cannot evade the aggregate cap.
            state['reservedBytes']+=len(body)
            with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream:
                stream.write(body);stream.flush();os.fsync(stream.fileno())
            state['bytes']+=len(body);state['saved']+=1
            state['complete']=state['complete'] and record['complete']
            state['responses'].append(dict(file=path.name,bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),
                complete=record['complete'],object=obj,method=method))
        except (Exception,KeyboardInterrupt) as failure:
            self.failure(failure,path.name)


def guest_call(remote,evidence,obj,method='info',payload=None):
    """Keep the original command/parser/error while copying selected responses."""
    capture=(obj,method) in GUEST_CAPTURE
    started=None
    if capture:
        try:started=snapshot()
        except (Exception,KeyboardInterrupt) as failure:evidence.failure(failure)
    raw=reply=error=None
    try:
        raw=remote('ubus -t 20 call '+obj+' '+method+' '+shlex.quote(json.dumps(payload or {})))
        reply=json.loads(raw)
        return reply
    except (Exception,KeyboardInterrupt) as failure:
        error=failure
        if raw is None and isinstance(getattr(failure,'stdout',None),bytes):raw=failure.stdout
        if raw is None and isinstance(failure,UnicodeDecodeError):raw=failure.object
        raise
    finally:
        if capture:
            finished=None
            try:finished=snapshot()
            except (Exception,KeyboardInterrupt) as failure:evidence.failure(failure)
            try:evidence.retain(obj,method,payload or {},raw,reply,error,started,finished)
            except (Exception,KeyboardInterrupt) as failure:evidence.failure(failure)


def verify_observations(observed, expected):
    """Require exactly one real server observation for every client/protocol."""
    keys = [(r['protocol'], r['token']) for r in observed]
    if len(keys) != len(expected) or set(keys) != set(expected):
        raise ValueError('missing/duplicate flow or unrecognized transaction')
    for row in observed:
        want = expected[(row['protocol'], row['token'])]
        if (row['source'][0] != want['wanIp'] or row['client'] != want['ip']
                or row['wan'] != want['wan']):
            raise ValueError('actual WAN source differs from expected client mapping')


def validate_page(reply, field, offset, limit, total=None, readable=False):
    """capped means more rows remain, not an unread/truncated inventory."""
    count, rows = reply.get('total'), reply.get(field)
    filtered_key = 'filtered' if field == 'sessions' else 'filteredCount'
    if (type(count) is not int or not 1 <= count <= 5000
            or total is not None and count != total
            or reply.get('ok') is False or not isinstance(rows, list)
            or type(reply.get(filtered_key)) is not int or reply.get(filtered_key) != count
            or type(reply.get('offset')) is not int or reply.get('offset') != offset
            or type(reply.get('limit')) is not int
            or reply.get('limit') != limit
            or not 1 <= len(rows) <= min(limit, count - offset)
            or reply.get('capped') is not (offset + len(rows) < count)
            or readable and (reply.get('read') is not True or reply.get('complete') is not True)):
        raise RuntimeError('unread or incomplete ' + field)
    return rows, count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'wire-clients', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--clients', type=int, default=1)
    parser.add_argument('--window', type=int, default=8)
    parser.add_argument('--client-order', choices=['forward','reverse'], default='forward')
    parser.add_argument('--prepare-only', action='store_true', help='Prepare selected owned fixtures; no TCP/UDP listeners or client traffic')
    parser.add_argument('--existing-clients-only', action='store_true', help='Require matching ready owned fixtures; never create, adopt or repair clients')
    args = parser.parse_args()
    if (os.geteuid() != 0 or os.environ.get('RIG_TARGET') != 'vm'
            or os.environ.get('RIG_MODE') != 'maintenance'):
        parser.error('root isolated VM maintenance is required')
    if not 1 <= args.clients <= 1000 or not 1 <= args.window <= 16:
        parser.error('clients 1..1000; concurrent clients 1..16')
    work = pathlib.Path(args.identity).resolve().parent.parent / 'work'
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    rig = pathlib.Path(__file__).resolve().parent
    output = pathlib.Path(args.output)
    report = {'task': 'TCP/UDP functional forwarding', 'vm': 'bm-scale-s500', 'ssh': '127.0.0.1:2222',
              'complete': False, 'clients': args.clients, 'window': args.window, 'elapsedClock': clock_name(),
              'clientOrder': args.client_order,
              'results': [], 'observed': [], 'errors': [], 'namespaceInventory': str(work / 'transport-clients'),
              'sourceSha256': {n: hashlib.sha256((rig / n).read_bytes()).hexdigest() for n in
                ['transport-vm.py', 'transport_clients.py', 'transport_client.py', 'dhcp_wire.py', 'peer_state.py', 'resource_limits.py', 'observe.py', 'elapsed_clock.py', 'host_neighbors.py']}}
    if args.existing_clients_only:
        report['existingClientsOnly'] = True
    if args.prepare_only:
        report.update(task='TCP/UDP fixture preparation', prepared=False, trafficAttempted=False)
    with output.open('x') as stream:
        stream.write('{}\n')
    def save():
        output.write_text(json.dumps(report, indent=2) + '\n')
    def peer_state(stage, sessions):
        evidence = dict(path=str(output.with_name(output.stem+'-peer-'+stage+'.json')), stage=stage)
        report.setdefault('peerEvidence', {})[stage] = evidence
        return read_peer_state([s['ip'] for s in sessions], work, evidence=evidence)
    neighbors=NeighborWatch(report,args.clients,save)
    def remote(command):
        return subprocess.run(ssh + [command], input=b'', capture_output=True, check=True, timeout=40).stdout.decode()
    guest_evidence=GuestEvidence(output,report)
    def call(obj, method='info', payload=None):
        return guest_call(remote,guest_evidence,obj,method,payload)
    def inventory(obj, method, field, **extra):
        rows, total = [], None
        while len(rows) < 5000:
            offset = len(rows)
            reply = call(obj, method, {**extra, 'offset': offset, 'limit': 500})
            page, total = validate_page(reply, field, offset, 500, total, method == 'sessions')
            rows.extend(page)
            if len(rows) == total:
                return rows
        raise RuntimeError('incomplete paginated inventory')
    stop = threading.Event()
    listeners, threads, expected = [], [], {}
    preparation_ready = False
    lock = threading.Lock()
    def receive(protocol, body, address):
        key = (protocol, body.hex())
        row = expected.get(key)
        item = {'protocol': protocol, 'token': body.hex(), 'source': address,
                'client': None if row is None else row['ip'],
                'wan': None if row is None else row['wan'],
                'matchesWan': row is not None and address[0] == row['wanIp']}
        with lock:
            report['observed'].append(item)
        return row is not None
    def tcp_connection(conn, address):
        try:
            with conn:
                conn.settimeout(8)
                body = b''
                while len(body) < 25:
                    part = conn.recv(25 - len(body))
                    if not part:
                        raise RuntimeError('short TCP request')
                    body += part
                if receive('tcp', body, address):
                    conn.sendall(body)
        except Exception as error:
            with lock:
                report['errors'].append('TCP listener: ' + str(error))
    def server(sock, protocol):
        while not stop.is_set():
            try:
                if protocol == 'tcp':
                    conn, address = sock.accept()
                    t = threading.Thread(target=tcp_connection, args=(conn, address), daemon=True)
                    with lock:
                        threads.append(t)
                    t.start()
                else:
                    body, address = sock.recvfrom(256)
                    if receive('udp', body, address):
                        sock.sendto(body, address)
            except socket.timeout:
                continue
            except OSError as error:
                if not stop.is_set():
                    with lock:
                        report['errors'].append(protocol + ' listener: ' + str(error))
                return
    try:
        pid = int((work / 'qemu.pid').read_text())
        qemu = pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
        if f'file={work}/openwrt.img,if=virtio,format=raw'.encode() not in qemu or not any(b'127.0.0.1:2222' in x for x in qemu):
            raise RuntimeError('not the owned loopback VM')
        report['board'] = call('system', 'board')
        if report['board']['hostname'] != 'bm-scale-s500' or report['board']['release']['target'] != 'x86/64':
            raise RuntimeError('wrong VM identity')
        neighbors.start()
        boot = remote('cat /proc/sys/kernel/random/boot_id').strip()
        report['guestBootId'] = boot
        lan_status = call('network.interface.lan', 'status')
        addresses = lan_status.get('ipv4-address', [])
        if lan_status.get('up') is not True or len(addresses) != 1 or addresses[0]['address'] != '10.10.0.1':
            raise RuntimeError('isolated LAN is not up')
        lan = ipaddress.ip_interface(f"{addresses[0]['address']}/{addresses[0]['mask']}")
        if lan.network.prefixlen != 21:
            raise RuntimeError('transport reference LAN must be 10.10.0.1/21')
        ports = [p.name for p in pathlib.Path('/sys/class/net/bmr-lan/brif').iterdir()]
        if not ports or any(not p.startswith('bmr-') for p in ports):
            raise RuntimeError('LAN bridge contains an unrelated port')
        report['kernelLimitsBefore'] = validate_limits(read_limits(remote), args.clients)
        report['arpOverflowsBefore'] = arp_overflows(remote('cat /proc/net/stat/arp_cache'))
        raw = pathlib.Path(args.wire_clients).read_bytes()
        proof = json.loads(raw)
        rows = verified_clients(proof, lan, boot, proof.get('requested'),
                                active_leases(remote('cat /tmp/dhcp.leases'), int(remote('date +%s'))))
        if len(rows) < args.clients:
            raise RuntimeError('not enough verified DHCP clients')
        report['dhcpEvidence'] = {'path': args.wire_clients, 'sha256': hashlib.sha256(raw).hexdigest()}
        sessions = inventory('bm.pppoe', 'sessions', 'sessions')
        binding_info = call('bm.wanbind')
        if binding_info.get('read') is not True or binding_info.get('complete') is not True:
            raise RuntimeError('binding publisher has not read the complete runtime')
        assignments = inventory('bm.wanbind', 'assignments', 'assignments', instance='rig_clients')
        by_wan = {r['section']: r for r in sessions}
        by_ip = {r['ip']: r for r in assignments}
        if len(by_wan) != len(sessions) or len(by_ip) != len(assignments):
            raise RuntimeError('duplicate session or client identity')
        report['peerBefore'] = peer_state('before', sessions)
        selected = []
        nonce = secrets.token_bytes(16)
        report['hostMemoryBefore'] = pathlib.Path('/proc/meminfo').read_text()
        for row in rows[:args.clients]:
            binding = by_ip.get(row['ip'], {})
            wan = by_wan.get(binding.get('wan'), {})
            if (binding.get('mac') != row['mac'] or binding.get('wanStatus') != 'bound'
                    or wan.get('status') != 'up' or binding.get('wanIp') != wan.get('ip')):
                raise RuntimeError('client is not bound to its current WAN')
            identity = (existing_client if args.existing_clients_only else ensure_client)(row, lan, work / 'transport-clients')
            token = b'BMS5' + nonce + identity['index'].to_bytes(4, 'big')
            client = {**identity, 'wan': binding['wan'], 'wanIp': binding['wanIp'], 'table': binding['table'], 'token': token.hex()}
            selected.append(client)
            for protocol in ['tcp', 'udp']:
                expected[(protocol, (token + protocol[0].encode()).hex())] = client
        if args.client_order == 'reverse': selected.reverse()
        report['selected'] = selected
        if not args.prepare_only:
            ports = {}
            for protocol, kind in [('tcp', socket.SOCK_STREAM), ('udp', socket.SOCK_DGRAM)]:
                sock = socket.socket(socket.AF_INET, kind)
                listeners.append(sock)
                sock.bind(('10.64.0.1', 0))
                sock.settimeout(.25)
                if protocol == 'tcp':
                    sock.listen(args.window * 2)
                ports[protocol + 'Port'] = sock.getsockname()[1]
                thread = threading.Thread(target=server, args=(sock, protocol), daemon=True)
                threads.append(thread)
                thread.start()
            report['listeners'] = {'address': '10.64.0.1', **ports}
            save()
            def client(one):
                spec = {'ip': one['ip'], 'peer': '10.64.0.1', 'token': one['token'], **ports}
                started = now()
                p = subprocess.run(['ip', 'netns', 'exec', one['namespace'], 'python3', str(rig / 'transport_client.py')],
                                   input=json.dumps(spec).encode(), capture_output=True, timeout=25)
                return {'ip': one['ip'], 'namespace': one['namespace'], 'exit': p.returncode,
                        'ms': (now() - started) * 1000, 'value': json.loads(p.stdout) if p.returncode == 0 else None,
                        'error': p.stderr.decode()}
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.window) as executor:
                futures = [executor.submit(client, one) for one in selected]
                for future in concurrent.futures.as_completed(futures):
                    report['results'].append(future.result())
            stop.set()
            for thread in list(threads):
                thread.join(timeout=10)
            if any(thread.is_alive() for thread in threads):
                raise RuntimeError('transport listener did not stop')
            if report['errors'] or any(row['exit'] != 0 for row in report['results']):
                raise RuntimeError('a real transport transaction failed')
            verify_observations(report['observed'], expected)
        after = inventory('bm.wanbind', 'assignments', 'assignments', instance='rig_clients')
        binding_info = call('bm.wanbind')
        if binding_info.get('read') is not True or binding_info.get('complete') is not True:
            raise RuntimeError('binding publisher lost complete runtime after the flows')
        current = {r['ip']: r for r in after}
        for one in selected:
            if any(current.get(one['ip'], {}).get(k) != one[k] for k in ['wan', 'wanIp', 'table', 'mac']):
                raise RuntimeError('binding changed during transport verification')
        report['peerAfter'] = peer_state('after', sessions)
        report['kernelLimitsAfter'] = read_limits(remote)
        report['arpOverflowsAfter'] = arp_overflows(remote('cat /proc/net/stat/arp_cache'))
        if report['kernelLimitsAfter'] != report['kernelLimitsBefore'] or report['arpOverflowsAfter'] != report['arpOverflowsBefore']:
            raise RuntimeError('resource conditions changed or neighbor table overflowed')
        if remote('cat /proc/sys/kernel/random/boot_id').strip() != boot:
            raise RuntimeError('guest rebooted')
        report['hostMemoryAfter'] = pathlib.Path('/proc/meminfo').read_text()
        report['complete'] = not args.prepare_only
        report['limitations'] = ['Functional payloads only, not sustained throughput.',
                                'Namespaces retain DHCP-verified addresses; renewals require a separate DHCP run.',
                                'Owned namespaces remain for further tests; echo listeners and clients exit.']
        if args.prepare_only:
            preparation_ready = True
            report.update(preparedClients=len(selected), limitations=[
                ('Existing owned fixtures validated only; no fixture creation or repair.' if args.existing_clients_only else
                 'Owned fixture creation only; no TCP/UDP listeners or client traffic were started.'),
                'Fixtures retain DHCP-verified addresses; current live ownership must be rechecked before use.',
                'Does not prove forwarding, shared-host firewall acceptance or performance.'])
    except Exception as error:
        report['error'] = str(error)
    finally:
        stop.set()
        for sock in listeners:
            sock.close()
        for thread in list(threads):
            thread.join(timeout=10)
        if args.prepare_only:
            try:
                host_ok = neighbors.finish()
            except Exception as error:
                host_ok = False
                report.setdefault('closingErrors', []).append('host neighbor closing: ' + str(error))
            try:
                report['sourceClosingEqual'] = report['sourceSha256'] == {
                    name: hashlib.sha256((rig / name).read_bytes()).hexdigest() for name in report['sourceSha256']}
            except Exception as error:
                report['sourceClosingEqual'] = False
                report.setdefault('closingErrors', []).append('source closing: ' + str(error))
            complete = preparation_ready and host_ok and report['sourceClosingEqual']
            report.update(complete=complete, prepared=complete)
        else:
            host_ok=neighbors.finish()
            report['complete']=report['complete'] and host_ok
        save()
        print(json.dumps({'report': str(output), 'vm': report['vm'], 'ssh': report['ssh'],
                          'complete': report['complete'], 'flows': len(report['observed']), 'error': report.get('error')}), flush=True)
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
