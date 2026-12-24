"""Bounded ARP/ICMP/PPPoE codec for the isolated rig (RFC 826/792/2516)."""
import ipaddress
import struct

from dhcp_wire import checksum


def mac_bytes(value):
    result = bytes.fromhex(value.replace(':', ''))
    if len(result) != 6:
        raise ValueError('invalid MAC')
    return result


def echo_frame(mac, gateway, source, target, identity, sequence, payload):
    echo = bytearray(struct.pack('!BBHHH', 8, 0, 0, identity, sequence) + payload)
    struct.pack_into('!H', echo, 2, checksum(echo))
    header = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, len(echo) + 20,
                                   sequence, 0, 64, 1, 0,
                                   ipaddress.IPv4Address(source).packed,
                                   ipaddress.IPv4Address(target).packed))
    struct.pack_into('!H', header, 10, checksum(header))
    return mac_bytes(gateway) + mac_bytes(mac) + b'\x08\x00' + header + echo


def arp_answer(frame, clients, gateway_ip, gateway_mac):
    if len(frame) < 42 or frame[12:14] != b'\x08\x06':
        return None
    hardware, proto, hlen, plen, op = struct.unpack_from('!HHBBH', frame, 14)
    if (hardware, proto, hlen, plen, op) != (1, 0x0800, 6, 4, 1):
        return None
    sender_mac, sender_ip, _, target_ip = struct.unpack_from('!6s4s6s4s', frame, 22)
    if (sender_mac != mac_bytes(gateway_mac) or frame[6:12] != sender_mac
            or sender_ip != ipaddress.IPv4Address(gateway_ip).packed):
        return None
    address = str(ipaddress.IPv4Address(target_ip))
    client = clients.get(address)
    if client is None:
        return None
    own_mac = mac_bytes(client['mac'])
    return (sender_mac + own_mac + b'\x08\x06' + struct.pack('!HHBBH6s4s6s4s',
            1, 0x0800, 6, 4, 2, own_mac, target_ip, sender_mac, sender_ip))


def echo_packet(frame, aux_vlan=None):
    """Read Ethernet/optional VLAN/optional PPPoE/IPv4/echo; reject bad lengths."""
    if len(frame) < 14:
        return None
    kind = struct.unpack_from('!H', frame, 12)[0]
    offset, tags, session = 14, [], None
    if aux_vlan is not None:
        tags.append(aux_vlan & 4095)
    while kind in (0x8100, 0x88a8):
        if len(tags) >= 2 or len(frame) < offset + 4:
            return None
        tag, kind = struct.unpack_from('!HH', frame, offset)
        tags.append(tag & 4095)
        offset += 4
    data = frame[offset:]
    if kind == 0x8864:
        if len(data) < 8:
            return None
        version, code, session, length = struct.unpack_from('!BBHH', data)
        if version != 0x11 or code != 0 or not 1 <= session < 65535 or len(data) < 6 + length:
            return None
        data = data[6:6 + length]
        if data.startswith(b'\x00\x21'):
            data = data[2:]
        elif data.startswith(b'\x21'):
            data = data[1:]
        else:
            return None
    elif kind != 0x0800:
        return None
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    header_length = (data[0] & 15) * 4
    length, fragment = struct.unpack_from('!HxxH', data, 2)
    if (header_length < 20 or length < header_length + 8 or len(data) < length
            or fragment & 0x3fff or data[9] != 1 or checksum(data[:header_length])):
        return None
    echo = data[header_length:length]
    kind, code, _, identity, sequence = struct.unpack_from('!BBHHH', echo)
    if kind not in (0, 8) or code != 0 or checksum(echo):
        return None
    return {'source': str(ipaddress.IPv4Address(data[12:16])),
            'target': str(ipaddress.IPv4Address(data[16:20])), 'ttl': data[8],
            'kind': kind, 'identity': identity, 'sequence': sequence, 'payload': echo[8:],
            'sourceMac': frame[6:12].hex(':'), 'targetMac': frame[:6].hex(':'),
            'vlans': tags, 'pppoeSession': session}


def wire_vlans(session, pool):
    """Derive actual tags from the read pool mode; direct slot is not a VLAN."""
    if (not isinstance(pool, dict) or session.get('pool') != pool.get('id')
            or pool.get('carrier') != 'eth2' or type(session.get('vlan')) is not int):
        raise ValueError('session does not belong to the isolated pool')
    slot = session['vlan']
    if pool.get('carrier_mode') == 'direct':
        if pool.get('mac_mode') == 'inherit' and session.get('device') == 'eth2' and 1 <= slot <= 4094:
            return []
    elif pool.get('carrier_mode') == 'vlan':
        if session.get('device') == f'eth2.{slot}' and 1 <= slot <= 4094:
            return [slot]
    raise ValueError('unsupported or inconsistent rig carrier/mode/device')


def select_clients(clients, by_ip, by_wan, count, pool=None):
    """Select leased clients by their current WAN pool, without inventing rows."""
    if type(count) is not int or not 1 <= count <= 5000:
        raise ValueError('invalid client count')
    selected = clients if pool is None else [row for row in clients
        if by_wan.get(by_ip.get(row['ip'], {}).get('wan'), {}).get('pool') == pool]
    if len(selected) < count:
        raise ValueError('not enough verified DHCP clients for the selected pool')
    return selected[:count]


def matches_forwarding(packet, client, peer, gateway_mac, payload, sequence, wan=False):
    if packet is None or packet['payload'] != payload or packet['sequence'] != sequence:
        return False
    if wan:
        return (packet['kind'] == 8 and packet['source'] == client['wanIp']
                and packet['target'] == peer and packet['ttl'] == 63
                and packet['vlans'] == client['wireVlans'] and packet['pppoeSession'] is not None)
    return (packet['kind'] == 0 and packet['source'] == peer and packet['target'] == client['ip']
            and packet['identity'] == client['identity'] and packet['ttl'] > 0
            and packet['sourceMac'] == gateway_mac and packet['targetMac'] == client['mac']
            and not packet['vlans'] and packet['pppoeSession'] is None)


def retry_budget_exhausted(pending, now):
    """Keep the last reply window even when no further sends are allowed."""
    return bool(pending) and all(probe['sample']['attempts'] >= 4 and probe['due'] <= now
                                 for probe in pending)
