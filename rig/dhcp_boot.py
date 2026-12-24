"""Validate historical DHCP proof without confusing it with a new boot's leases."""
import math
import re

from dhcp_renew import lease_expirations
from dhcp_wire import active_leases, verified_clients

BOOT = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'


def expected_address_hints(snapshot, lan, current_boot, count, server_mac):
    """Read old ACK identities as hints, never as current ACKs or leases."""
    if (not isinstance(snapshot, dict) or type(count) is not int or count != 1000
            or snapshot.get('complete') is not True or 'error' in snapshot
            or snapshot.get('kind') != 'DHCP wire emulation; not independent network stacks'
            or snapshot.get('vm') not in ('QEMU scale rig', 'bm-scale-s500')
            or not isinstance(current_boot, str) or not re.fullmatch(BOOT, current_boot)
            or snapshot.get('guestBootId') != current_boot or str(lan) != '10.10.0.1/21'
            or type(snapshot.get('reusedAcknowledged')) is not int or snapshot['reusedAcknowledged'] != 0
            or type(snapshot.get('newAcknowledged')) is not int or snapshot['newAcknowledged'] != count
            or not isinstance(server_mac, str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', server_mac)
            or int(server_mac[:2], 16) & 1 or server_mac == '00:00:00:00:00:00'):
        raise ValueError('expected addresses require genuine same-boot original-LAN1000 ACK hints')
    sources = snapshot.get('sourceSha256')
    names = ['dhcp-wire-vm.py', 'dhcp_wire.py', 'dhcp_boot.py', 'dhcp_renew.py',
             'elapsed_clock.py', 'load_topology.py', 'transport_clients.py', 'observe.py',
             'bm-test.py', 'rig_cases.py', 'rig_runner.py']
    if not isinstance(sources, dict) or any(not isinstance(sources.get(n), str)
            or not re.fullmatch('[0-9a-f]{64}', sources[n]) for n in names):
        raise ValueError('expected-address historical source pins are missing')
    rows = snapshot.get('clients')
    expected = {bytes([2,66,57,0,i//256,i%256]).hex(':'): f'bmr-wire{i:04d}' for i in range(1,count+1)}
    if (not isinstance(rows, list) or len(rows) != count or any(not isinstance(r, dict)
            or not isinstance(r.get('mac'), str) or r['mac'] not in expected or not isinstance(r.get('ip'), str)
            or r.get('hostname') != expected[r['mac']] or r.get('serverMac') != server_mac for r in rows)):
        raise ValueError('expected-address hints have missing or foreign identities')
    # This set describes the recorded rows ONLY. It is deliberately not an
    # active server-lease observation or authorization to forward traffic.
    rows = verified_clients(snapshot, lan, current_boot, count, {(r['mac'],r.get('ip')) for r in rows})
    return [dict(r) for r in rows], {r['xid'] for r in rows}


def reacquire_clients(snapshot, lan, current_boot, current_time, config, count, server_mac):
    """Read CLOSED same-boot renewal proof as expired address hints only.

    This separate opt-in does not change renewal, resume or before-boot rules.
    leaseAfter is the historical server observation, never an active lease.
    """
    flags = ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged', 'namespaceRestored']
    kind = 'DHCP unicast RENEWING through existing client namespaces'
    if (not isinstance(snapshot, dict) or type(count) is not int or count != 1000
            or snapshot.get('complete') is not True or 'error' in snapshot or snapshot.get('kind') != kind
            or snapshot.get('vm') != 'bm-scale-s500' or snapshot.get('ssh') != '127.0.0.1:2222'
            or not isinstance(current_boot, str) or not re.fullmatch(BOOT, current_boot)
            or snapshot.get('guestBootId') != current_boot or snapshot.get('lan') != str(lan)
            or str(lan.ip) != '10.10.0.1' or type(current_time) is not int or current_time <= 0
            or not isinstance(config, str) or not config or snapshot.get('configBefore') != config
            or not all(snapshot.get(key) is True for key in flags)
            or any(type(snapshot.get(key)) is not int or snapshot[key] != count
                   for key in ['requested', 'acknowledged', 'renewed', 'sent'])
            or type(snapshot.get('reusedAcknowledged')) is not int or snapshot['reusedAcknowledged'] != 0):
        raise ValueError('reacquisition requires closed same-boot original-LAN renewal proof for 1000 clients')
    sources = snapshot.get('sourceSha256')
    expected_sources = ['dhcp-renew-vm.py', 'dhcp_renew.py', 'dhcp_wire.py', 'transport_clients.py',
                        'elapsed_clock.py', 'observe.py', 'rig_runner.py']
    origin = snapshot.get('input')
    if (not isinstance(sources, dict) or not all(isinstance(sources.get(key), str)
            and re.fullmatch(r'[0-9a-f]{64}', sources[key]) for key in expected_sources)
            or not isinstance(origin, dict) or not isinstance(origin.get('path'), str) or not origin['path']
            or not isinstance(origin.get('sha256'), str) or not re.fullmatch(r'[0-9a-f]{64}', origin['sha256'])):
        raise ValueError('historical renewal source/input pins are missing')
    def finite(value):
        return type(value) in (int, float) and math.isfinite(value)
    elapsed, network = snapshot.get('elapsedSeconds'), snapshot.get('networkElapsedSeconds')
    if not finite(elapsed) or not finite(network) or not 0 < network <= elapsed:
        raise ValueError('historical renewal chronology is invalid')
    if (not isinstance(server_mac, str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', server_mac)
            or int(server_mac[:2], 16) & 1 or server_mac == '00:00:00:00:00:00'):
        raise ValueError('current DHCP server MAC is invalid')
    rows = snapshot.get('clients')
    expected = {bytes([2, 66, 57, 0, i // 256, i % 256]).hex(':'): f'bmr-wire{i:04d}'
                for i in range(1, count + 1)}
    if not isinstance(rows, list) or len(rows) != count or any(not isinstance(row, dict) for row in rows):
        raise ValueError('historical renewal has missing client rows')
    before, after = snapshot.get('leaseBefore'), snapshot.get('leaseAfter')
    if (not isinstance(before, dict) or not isinstance(after, dict)
            or set(before) != set(expected) or set(after) != set(expected)
            or any(type(before[mac]) is not int or type(after[mac]) is not int
                   or not 0 < before[mac] < after[mac] <= current_time for mac in expected)):
        raise ValueError('historical leaseAfter must be complete, extended and now expired')
    historical_xids = set()
    for row in rows:
        sent, ack = row.get('sentAtSeconds'), row.get('acknowledgedAtSeconds')
        previous = row.get('previousXid')
        renewal, rebind, lease = row.get('renewAfterSeconds'), row.get('rebindAfterSeconds'), row.get('leaseSeconds')
        if (not isinstance(row.get('mac'), str) or row['mac'] not in expected
                or not isinstance(row.get('ip'), str) or row.get('hostname') != expected[row['mac']]
                or row.get('serverMac') != server_mac or type(lease) is not int or not 300 <= lease < 0xffffffff
                or type(previous) is not int or not 0 <= previous <= 0xffffffff or previous in historical_xids
                or not finite(sent) or not finite(ack) or not 0 <= sent <= ack <= network
                or not finite(renewal) or not finite(rebind) or not 0 < renewal < rebind < lease):
            raise ValueError('historical renewal identity/server/packet chronology is invalid')
        historical_xids.add(previous)
    # Validate historical rows against their recorded scope, not current leases.
    rows = verified_clients(snapshot, lan, current_boot, count, {(row['mac'], row.get('ip')) for row in rows})
    if historical_xids.intersection(row['xid'] for row in rows):
        raise ValueError('historical renewal reused transactions')
    historical_xids.update(row['xid'] for row in rows)
    return [dict(row) for row in rows], dict(after), historical_xids


def before_boot_clients(snapshot, lan, current_boot, current_time, config, count):
    """Return client identities to renew, NOT fresh forwarding evidence.

    The caller pins the snapshot bytes before shutdown. Only the subsequently
    received ACKs and the current server lease file can certify the new boot.
    """
    old_boot = snapshot.get('guestBootId', '')
    if (type(count) is not int or not 1 <= count <= 1000
            or snapshot.get('case') != 'DHCP-before-boot' or snapshot.get('complete') is not True
            or snapshot.get('vm') != 'bm-scale-s500' or snapshot.get('ssh') != '127.0.0.1:2222'
            or snapshot.get('lan') != str(lan) or type(snapshot.get('requested')) is not int or snapshot['requested'] != count
            or not isinstance(old_boot, str) or not re.fullmatch(BOOT, old_boot)
            or not isinstance(current_boot, str) or not re.fullmatch(BOOT, current_boot) or old_boot == current_boot
            or type(current_time) is not int or type(snapshot.get('serverTime')) is not int
            or current_time < snapshot['serverTime'] or not config or snapshot.get('configBefore') != config
            or not all(snapshot.get(key) is True for key in ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged', 'namespaceRestored'])):
        raise ValueError('before-boot evidence does not match this new boot/configuration/time/scope')
    rows = verified_clients(snapshot['wireReport'], lan, old_boot, count,
                            active_leases(snapshot['leaseText'], snapshot['serverTime']))
    # These expirations describe the PREVIOUS boot, and prevent an expired
    # client from incorrectly using RENEWING instead of a new acquisition.
    expiry = lease_expirations(snapshot['leaseText'], rows, current_time)
    if expiry != snapshot.get('leaseBefore'):
        raise ValueError('historical lease proof changed')
    return rows, expiry


def cached_boot_clients(snapshot, lan, current_boot, current_time, config, count):
    """Validate old addresses as DISCOVER hints, never as current leases/ACKs.

    Expiration now is allowed only for a fresh full acquisition. The original
    capture must still prove valid leases at capture time; renewal keeps its
    stricter current-time check in before_boot_clients().
    """
    if not isinstance(snapshot, dict):
        raise ValueError('cached lease capture must be an object')
    recorded_time = snapshot.get('serverTime')
    if type(current_time) is not int or type(recorded_time) is not int or current_time < recorded_time:
        raise ValueError('cached lease time is invalid')
    rows, expiry = before_boot_clients(snapshot, lan, current_boot, recorded_time, config, count)
    expected = {bytes([2, 66, 57, 0, i // 256, i % 256]).hex(':'): f'bmr-wire{i:04d}'
                for i in range(1, count + 1)}
    if ({row['mac'] for row in rows} != set(expected)
            or any(row.get('hostname') != expected[row['mac']] for row in rows)):
        raise ValueError('cached identities do not match the original isolated client set')
    return rows, expiry


def check_current_leases(text, rows, now):
    """Allow absent leases, but never request an IP owned by another client."""
    pairs = {(row['mac'], row['ip']) for row in rows}
    macs, ips = {mac for mac, _ in pairs}, {ip for _, ip in pairs}
    seen = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3: raise ValueError('current lease record malformed')
        expiry, mac, ip = int(parts[0]), parts[1].lower(), parts[2]
        if mac not in macs and ip not in ips: continue
        if (mac, ip) not in pairs or (mac, ip) in seen or expiry <= now:
            raise ValueError('new boot has a conflicting, duplicated or expired client lease')
        seen.add((mac, ip))
    return len(seen)
