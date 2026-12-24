"""Small DHCP packet codec for the isolated rig, per RFC 2131/2132.

It creates Ethernet frames; it never binds host UDP ports or configures an IP.
This is a client emulator, not a general network stack or DHCP implementation.
"""
import ipaddress
import struct
from transport_clients import client_identity

COOKIE = b'\x63\x82\x53\x63'


def verify_topology_acks(rows, definition, *, upgrade_fixture=None):
    """Check acquired identities against the LAN, not planned DHCP IP order.

    The wire caller separately verifies ACK packets and current server leases.
    Use the same pool/identity guard as namespace creation and forwarding.
    """
    expected={c['mac']:c for c in definition['clients'] if c['method']=='dhcp'}
    if len(rows)!=definition['dhcpClients'] or len(rows)!=len(expected):
        raise ValueError('DHCP topology has missing client identities')
    lan=ipaddress.ip_interface(definition['gateway']+'/'+str(definition['prefix']))
    seen_macs,seen_ips=set(),set()
    for row in rows:
        mac=row['mac'].hex(':') if isinstance(row.get('mac'),bytes) else row.get('mac')
        if row.get('state')!='bound' or mac not in expected or row.get('hostname')!=expected[mac]['hostname'] or mac in seen_macs:
            raise ValueError('DHCP topology has unacknowledged, unknown or duplicate clients')
        identity=(client_identity(dict(mac=mac,ip=row.get('ip')),lan,definition) if upgrade_fixture is None else
                  client_identity(dict(mac=mac,ip=row.get('ip')),lan,upgrade_fixture=upgrade_fixture))
        if identity['ip'] in seen_ips:raise ValueError('DHCP topology has duplicate addresses')
        seen_macs.add(mac);seen_ips.add(identity['ip'])


def active_leases(text, now):
    pairs = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3:
            raise ValueError('malformed DHCP lease row')
        expires = int(fields[0])
        if expires == 0 or expires > now:
            pairs.add((fields[1].lower(), fields[2]))
    return pairs


def _verified_acks(rows, lan, leases):
    """Validate ACK rows without interpreting the enclosing run's outcome."""
    ips, macs, transactions = set(), set(), set()
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict) or not isinstance(row.get('mac'), str):
            raise ValueError(f'wire-client evidence row {index}: invalid ACK row or MAC type')
        try:
            ip = ipaddress.IPv4Address(row.get('ip', ''))
        except ValueError as error:
            raise ValueError(f'wire-client evidence row {index}: invalid IPv4 address') from error
        mac = row.get('mac', '').lower()
        xid = row.get('xid')
        try:
            valid_mac = len(mac.split(':')) == 6 and len(bytes.fromhex(mac.replace(':', ''))) == 6
        except ValueError:
            valid_mac = False
        checks = (
            (row.get('state') == 'bound', 'ACK is not bound'),
            (row.get('offer') == str(ip), 'offer does not match the ACK address'),
            (ip in lan.network and ip not in (lan.ip, lan.network.network_address, lan.network.broadcast_address),
             'address is outside the usable LAN'),
            (valid_mac and mac.startswith('02:42:39:00:'), 'invalid isolated-client MAC'),
            (type(xid) is int and 0 <= xid <= 0xffffffff, 'invalid transaction ID'),
            (type(row.get('leaseSeconds')) is int and row['leaseSeconds'] >= 300, 'invalid lease duration'),
            (bool(row.get('serverMac')), 'missing DHCP server MAC'),
            ((mac, str(ip)) in leases, 'MAC/IP pair is absent from the supplied active leases'),
            (str(ip) not in ips, 'duplicate ACK address'),
            (mac not in macs, 'duplicate ACK MAC'),
            (type(xid) is int and xid not in transactions, 'duplicate transaction ID'),
        )
        for valid, reason in checks:
            if not valid:
                raise ValueError(f'wire-client evidence row {index}: {reason}')
        ips.add(str(ip))
        macs.add(mac)
        transactions.add(xid)
    return rows


def verified_clients(recorded, lan, boot, count, leases, *, upgrade_fixture=None):
    """Recheck saved ACK evidence against this boot and CURRENT server leases."""
    endpoint='127.0.0.1:2222'
    if upgrade_fixture is not None:
        from upgrade_fixture import validate_environment,environment_sha,selected_clients
        value=validate_environment(upgrade_fixture);endpoint='127.0.0.1:2223'
        if count!=2 or str(lan)!=value['lan'] or recorded.get('environmentSha256')!=environment_sha(value):
            raise ValueError('exact two-client upgrade DHCP environment required')
    if (recorded.get('complete') is not True or recorded.get('ssh') != endpoint
            or recorded.get('requested') != count or recorded.get('acknowledged') != count
            or recorded.get('lan') != str(lan) or recorded.get('guestBootId') != boot):
        raise ValueError('wire-client evidence does not match this VM boot, LAN or count')
    rows = recorded.get('clients', [])
    if not isinstance(rows, list) or len(rows) != count:
        raise ValueError('wire-client evidence has missing rows')
    result=_verified_acks(rows, lan, leases)
    if upgrade_fixture is not None:selected_clients(result,upgrade_fixture)
    return result


def resumable_acks(recorded, lan, boot, count, leases, expected_clients=None):
    """Return only previously ACKed identities, never promote a partial run.

    The new acquisition must use new transactions for unfinished handshakes
    and retain provenance of this report. Forwarding still requires a complete
    report through verified_clients(), including all current active leases.
    """
    if (not isinstance(recorded, dict) or type(count) is not int or not 1 <= count <= 5000):
        raise ValueError('invalid resume report or client count')
    if (type(recorded.get('complete')) is not bool
            or recorded.get('ssh') != '127.0.0.1:2222'
            or type(recorded.get('requested')) is not int or recorded['requested'] != count
            or recorded.get('lan') != str(lan) or recorded.get('guestBootId') != boot):
        raise ValueError('resume evidence does not match this VM boot, LAN or count')
    rows = recorded.get('clients', [])
    if not isinstance(rows, list) or len(rows) != count:
        raise ValueError('resume evidence has missing rows')
    transactions = set()
    if expected_clients is not None and len(expected_clients) != count:
        raise ValueError('resume plan has missing client identities')
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError('resume evidence has an invalid client row')
        expected = bytes([2, 66, 57, 0, index // 256, index % 256]).hex(':')
        hostname = f'bmr-wire{index:04d}'
        if expected_clients is not None:
            expected = expected_clients[index-1]['mac']
            hostname = expected_clients[index-1]['hostname']
        xid = row.get('xid')
        if (row.get('mac') != expected or row.get('hostname') != hostname
                or row.get('state') not in ('bound', 'pending', 'discover', 'request')
                or type(xid) is not int or not 0 <= xid <= 0xffffffff or xid in transactions):
            raise ValueError('resume evidence has invalid or duplicate client identities')
        transactions.add(xid)
    bound = [row for row in rows if row['state'] == 'bound']
    if (type(recorded.get('acknowledged')) is not int or recorded['acknowledged'] != len(bound)
            or (recorded['complete'] and len(bound) != count)):
        raise ValueError('resume evidence has inconsistent ACK counts')
    return [dict(row) for row in _verified_acks(bound, lan, leases)]


def checksum(data):
    data = bytes(data)  # padding must not mutate a caller's bytearray packet
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def options(data):
    result = {}
    offset = 0
    while offset < len(data):
        code = data[offset]
        offset += 1
        if code == 255:
            return result
        if code == 0:
            continue
        if offset == len(data):
            raise ValueError('truncated DHCP option length')
        length = data[offset]
        offset += 1
        if offset + length > len(data) or code in result:
            raise ValueError('truncated or duplicate DHCP option')
        result[code] = data[offset:offset + length]
        offset += length
    raise ValueError('missing DHCP option terminator')


def client_frame(mac, xid, hostname, offered=None, server=None, *, preferred=None):
    if len(mac) != 6 or not 1 <= len(hostname.encode('ascii')) <= 63:
        raise ValueError('invalid client identity')
    if (offered is None) != (server is None):
        raise ValueError('request requires both offer and server')
    if preferred is not None and offered is not None:
        raise ValueError('cached address belongs only to DISCOVER, not REQUEST')
    bootp = bytearray(236)
    struct.pack_into('!BBBBIHH', bootp, 0, 1, 1, 6, 0, xid, 0, 0x8000)
    bootp[28:34] = mac
    kind = 1 if offered is None else 3
    opt = bytes([53, 1, kind, 61, 7, 1]) + mac
    opt += bytes([12, len(hostname)]) + hostname.encode('ascii')
    opt += bytes([55, 4, 1, 3, 51, 54, 57, 2, 2, 64])
    if offered is not None:
        opt += bytes([50, 4]) + ipaddress.IPv4Address(offered).packed
        opt += bytes([54, 4]) + ipaddress.IPv4Address(server).packed
    elif preferred is not None:
        # RFC 2131 section 3.5: a DISCOVER may suggest a cached address.
        # It remains an unconfigured client, with no ciaddr/server identifier.
        opt += bytes([50, 4]) + ipaddress.IPv4Address(preferred).packed
    payload = (bytes(bootp) + COOKIE + opt + b'\xff').ljust(300, b'\0')
    udp = struct.pack('!HHHH', 68, 67, len(payload) + 8, 0) + payload
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, len(udp) + 20, xid & 65535,
                         0, 64, 17, 0, b'\0' * 4, b'\xff' * 4)
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    return b'\xff' * 6 + mac + b'\x08\x00' + header + udp


def offered_address(answer, client, lan):
    if (not answer or answer['kind'] != 2 or client.get('state') != 'discover'
            or answer['xid'] != client['xid'] or answer['mac'] != client['mac']
            or answer['server'] != str(lan.ip)):
        return None
    offered = ipaddress.IPv4Address(answer['ip'])
    if offered not in lan.network or offered in (lan.ip, lan.network.network_address, lan.network.broadcast_address):
        raise ValueError('DHCP offer is outside the usable isolated LAN')
    if client.get('preferred') is not None and str(offered) != client['preferred']:
        raise ValueError('server did not offer the cached address; fixture recovery is incomplete')
    return str(offered)


def reply(frame):
    if len(frame) < 14 + 20 + 8 + 240 or frame[12:14] != b'\x08\x00':
        return None
    ip = frame[14:]
    ihl = (ip[0] & 15) * 4
    total = struct.unpack_from('!H', ip, 2)[0]
    if ip[0] >> 4 != 4 or ihl < 20 or total > len(ip) or total < ihl + 248:
        return None
    if ip[9] != 17 or struct.unpack_from('!H', ip, 6)[0] & 0x3fff:
        return None
    if checksum(ip[:ihl]):
        return None
    udp = ip[ihl:total]
    sport, dport, length = struct.unpack_from('!HHH', udp)
    if (sport, dport) != (67, 68) or length != len(udp):
        return None
    bootp = udp[8:]
    if bootp[:3] != b'\x02\x01\x06' or bootp[236:240] != COOKIE:
        return None
    try:
        opt = options(bootp[240:])
        if 52 in opt or len(opt.get(53, b'')) != 1:
            return None  # option overload is outside this bounded rig codec
        if 54 in opt and len(opt[54]) != 4:
            return None
        return {'xid': struct.unpack_from('!I', bootp, 4)[0], 'mac': bootp[28:34],
                'ip': str(ipaddress.IPv4Address(bootp[16:20])), 'kind': opt[53][0],
                'server': str(ipaddress.IPv4Address(opt.get(54, ip[12:16]))),
                'sourceMac': frame[6:12].hex(':'), 'options': opt}
    except (ValueError, struct.error):
        return None


def accepted(answer, client, lan):
    """An ACK alone is insufficient: bind it to the selected offer and subnet."""
    if not answer or answer['kind'] != 5 or client.get('state') != 'request':
        return False
    if answer['xid'] != client['xid'] or answer['mac'] != client['mac']:
        return False
    if answer['server'] != str(lan.ip) or answer['ip'] != client.get('offer'):
        return False
    opt = answer['options']
    if len(opt.get(1, b'')) != 4 or len(opt.get(51, b'')) != 4:
        return False
    if str(ipaddress.IPv4Address(opt[1])) != str(lan.network.netmask):
        return False
    address = ipaddress.IPv4Address(answer['ip'])
    return (address in lan.network and address not in (lan.ip, lan.network.network_address,
            lan.network.broadcast_address) and struct.unpack('!I', opt[51])[0] >= 300)


def restart_after_nak(answer, client, lan, next_xid, now, delay):
    """RFC 2131 3.1: NAK returns an acquiring client to initialization.

    Offers need not reserve an address. A different client may acquire it
    before REQUEST, so restart with a new transaction and bounded backoff.
    Old/mismatched packets cannot revoke a lease or restart another client.
    """
    if (not answer or answer['kind'] != 6 or client.get('state') != 'request'
            or answer['xid'] != client['xid'] or answer['mac'] != client['mac']
            or answer['server'] != str(lan.ip)):
        return False
    if not isinstance(next_xid, int) or not 0 <= next_xid <= 0xffffffff or next_xid == client['xid']:
        raise ValueError('NAK restart requires a new transaction')
    if not 1 <= delay <= 10:
        raise ValueError('NAK backoff must be 1..10 seconds')
    client['naks'] = client.get('naks', 0) + 1
    if client['naks'] > 3:
        raise RuntimeError('DHCP NAK budget exhausted for ' + client['hostname'])
    for key in ['offer', 'ip', 'serverMac', 'leaseSeconds']:
        client.pop(key, None)
    client.update(state='discover', xid=next_xid, due=now+delay, tries=0)
    return True
