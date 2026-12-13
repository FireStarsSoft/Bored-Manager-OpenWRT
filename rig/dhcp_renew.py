"""Bounded DHCP RENEWING client for the isolated, already configured LAN.

RFC 2131 sections 4.3.2/4.4.5: unicast DHCPREQUEST with ciaddr, without
requested-address or server-identifier options. An ACK must extend a real
lease; cached ACKs and a new DISCOVER handshake cannot prove renewal.
"""
import ipaddress
import json
import os
import pathlib
import secrets
import select
import socket
import struct

from dhcp_wire import COOKIE, options
from elapsed_clock import now
from transport_clients import client_identity, link, run


def renewal_payload(client):
    mac = bytes.fromhex(client['mac'].replace(':', ''))
    hostname = client['hostname'].encode('ascii')
    xid = client['xid']
    if len(mac) != 6 or not 1 <= len(hostname) <= 63 or type(xid) is not int or not 0 <= xid <= 0xffffffff:
        raise ValueError('invalid renewal identity')
    bootp = bytearray(236)
    struct.pack_into('!BBBBIHH', bootp, 0, 1, 1, 6, 0, xid, 0, 0)
    bootp[12:16] = ipaddress.IPv4Address(client['ip']).packed
    bootp[28:34] = mac
    opt = bytes([53, 1, 3, 61, 7, 1]) + mac
    opt += bytes([12, len(hostname)]) + hostname
    # Keep the request list and client identifier used at initial acquisition.
    opt += bytes([55, 4, 1, 3, 51, 54, 57, 2, 2, 64, 255])
    return (bytes(bootp) + COOKIE + opt).ljust(300, b'\0')


def renewal_reply(body, sender, client, lan):
    """Ignore unrelated packets; reject an invalid response to this request."""
    if sender != (str(lan.ip), 67) or len(body) < 240:
        return None
    if struct.unpack_from('!I', body, 4)[0] != client['xid'] or body[28:34] != bytes.fromhex(client['mac'].replace(':', '')):
        return None
    if body[:4] != b'\x02\x01\x06\0' or body[236:240] != COOKIE or body[24:28] != b'\0' * 4:
        raise ValueError('invalid BOOTREPLY for this renewal')
    opt = options(body[240:])
    if 52 in opt or opt.get(54) != lan.ip.packed:
        raise ValueError('renewal has unsupported overload or wrong server identifier')
    if opt.get(53) == b'\x06':
        raise ValueError('DHCPNAK during renewal: ' + opt.get(56, b'').decode(errors='replace'))
    if opt.get(53) != b'\x05' or body[16:20] != ipaddress.IPv4Address(client['ip']).packed:
        raise ValueError('renewal did not ACK the existing client address')
    if opt.get(1) != lan.network.netmask.packed or len(opt.get(51, b'')) != 4:
        raise ValueError('renewal subnet or lease duration unread')
    lease = struct.unpack('!I', opt[51])[0]
    if not 300 <= lease < 0xffffffff:
        raise ValueError('renewal requires a finite lease of at least 300 seconds')
    timers = {}
    for code, label, default in [(58, 'renewAfterSeconds', lease * .5), (59, 'rebindAfterSeconds', lease * .875)]:
        if code in opt and len(opt[code]) != 4:
            raise ValueError('malformed DHCP timer')
        timers[label] = struct.unpack('!I', opt[code])[0] if code in opt else default
    if not 0 < timers['renewAfterSeconds'] < timers['rebindAfterSeconds'] < lease:
        raise ValueError('invalid DHCP renewal/rebinding timers')
    return {'leaseSeconds': lease, **timers}


def lease_expirations(text, clients, now):
    wanted = {(row['mac'], row['ip']) for row in clients}
    wanted_macs = {mac for mac, _ in wanted}
    wanted_ips = {ip for _, ip in wanted}
    if len(wanted) != len(clients) or len(wanted_macs) != len(clients) or len(wanted_ips) != len(clients):
        raise ValueError('duplicate renewal client')
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3:
            raise ValueError('malformed DHCP lease row')
        expires, mac, address = int(fields[0]), fields[1].lower(), fields[2]
        if mac not in wanted_macs and address not in wanted_ips:
            continue
        if (mac, address) not in wanted or mac in result or expires <= now:
            raise ValueError('renewal lease is duplicate, expired, infinite or reassigned')
        result[mac] = expires
    if set(result) != wanted_macs:
        raise ValueError('renewal lease missing')
    return result


def verify_extended(before, after, clients):
    if set(before) != {row['mac'] for row in clients} or set(after) != set(before):
        raise ValueError('renewal proof has incomplete lease scope')
    for row in clients:
        if row.get('state') != 'bound' or row.get('previousXid') == row.get('xid') or after[row['mac']] <= before[row['mac']]:
            raise ValueError('a fresh ACK and strictly extended server lease are required')


def exchange_renewals(rows, identities, lan, report, rate, window, checkpoint):
    """Send new requests through validated existing namespaces; always close FDs.

    Callers own pre/post server-lease verification. This function only proves
    fresh wire ACKs, never the whole run's completion or a repaired client.
    """
    if (not rows or len(rows) != len(identities) or type(rate) is not int or not 1 <= rate <= 40
            or type(window) is not int or not 1 <= window <= 8 or report.get('clients')):
        raise ValueError('invalid renewal exchange scope or rate')
    active = {}
    used = {row['xid'] for row in rows}
    report.update(clients=[], sent=0, acknowledged=0, renewed=0, reusedAcknowledged=0)
    for row in rows:
        xid = secrets.randbits(32)
        while xid in used:
            xid = secrets.randbits(32)
        used.add(xid)
        report['clients'].append({**row, 'previousXid': row['xid'], 'xid': xid, 'state': 'pending', 'tries': 0})
    checkpoint()
    cursor, next_send, start = 0, now(), now()
    try:
        while cursor < len(rows) or active:
            current = now()
            if cursor < len(rows) and len(active) < window and current >= next_send:
                row = report['clients'][cursor]
                sock = open_client_socket(identities[cursor])
                active[sock] = {'row': row, 'deadline': current+15}
                row.update(state='renewing', sentAtSeconds=current-start, tries=1)
                packet = renewal_payload(row)
                if sock.sendto(packet, (str(lan.ip), 67)) != len(packet):
                    raise RuntimeError('partial DHCP datagram send')
                report['sent'] += 1; cursor += 1; next_send = current+1/rate
            readable, _, _ = select.select(list(active), [], [], min(.02, 1/rate))
            for sock in readable:
                data, sender = sock.recvfrom(65535)
                row = active[sock]['row']
                ack = renewal_reply(data, sender, row, lan)
                if ack is None: continue
                row.update(ack, state='bound', acknowledgedAtSeconds=now()-start)
                report['acknowledged'] += 1; report['renewed'] += 1
                sock.close(); del active[sock]
                if report['acknowledged'] % 50 == 0: checkpoint()
            if any(now() > entry['deadline'] for entry in active.values()):
                raise RuntimeError('renewal ACK timeout; no automatic reacquisition or namespace repair')
    finally:
        for sock in active: sock.close()
        report['networkElapsedSeconds'] = now()-start
        checkpoint()


def inspect_client(client, lan, directory):
    """Read existing namespace ownership, addresses and routes; never repair."""
    identity = client_identity(client, lan)
    directory = pathlib.Path(directory)
    names = {k: identity[k] for k in ['bridge', 'uplink', 'downlink']}
    for name, expected in [(identity['namespace'], identity), (identity['bridge'], names)]:
        file = directory / (name + '.json')
        if file.is_symlink() or json.loads(file.read_text()) != {'identity': expected, 'state': 'ready'}:
            raise ValueError('renewal requires an existing owned ready namespace/bridge')
    host, eth = link(identity['veth']), link('eth0', identity['namespace'])
    uplink, downlink = link(identity['uplink']), link(identity['downlink'])
    addresses = json.loads(run(['ip', '-n', identity['namespace'], '-j', '-4', 'addr', 'show', 'dev', 'eth0']))
    routes = json.loads(run(['ip', '-n', identity['namespace'], '-j', '-4', 'route', 'show', 'default']))
    if (not all([host, eth, uplink, downlink]) or host.get('master') != identity['bridge']
            or uplink.get('master') != 'bmr-lan' or downlink.get('master') != identity['bridge']
            or eth.get('address') != identity['mac'] or 'UP' not in eth.get('flags', [])
            or [(v['local'], v['prefixlen']) for item in addresses for v in item.get('addr_info', [])]
                != [(identity['ip'], identity['prefix'])]
            or len(routes) != 1 or routes[0].get('gateway') != identity['gateway'] or routes[0].get('dev') != 'eth0'):
        raise ValueError('renewal client topology/MAC/IP/route differs from ACK evidence')
    return identity


def open_client_socket(identity):
    """Create a real UDP socket in an existing client namespace, then leave it.

    The socket keeps its network namespace. The caller always returns to the
    host namespace before it can run SSH, subprocesses or another client.
    """
    original = os.open('/proc/self/ns/net', os.O_RDONLY)
    target = None
    sock = None
    try:
        target = os.open('/var/run/netns/' + identity['namespace'], os.O_RDONLY | os.O_NOFOLLOW)
        os.setns(target, os.CLONE_NEWNET)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'eth0\0')
        sock.bind((identity['ip'], 68))
        sock.setblocking(False)
        return sock
    except BaseException:
        if sock is not None:
            sock.close()
        raise
    finally:
        try:
            os.setns(original, os.CLONE_NEWNET)
        except BaseException:
            if sock is not None:
                sock.close()
            raise
        finally:
            if target is not None:
                os.close(target)
            os.close(original)
