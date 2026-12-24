"""One Linux-stack TCP and UDP echo transaction inside an owned rig namespace."""
import ipaddress
import json
import socket
import sys

from elapsed_clock import now, clock_name


def source_address(spec):
    source = ipaddress.IPv4Address(spec['ip'])
    if 'upgradeFixture' in spec:
        from upgrade_fixture import validate_environment
        value=validate_environment(spec['upgradeFixture'])
        network=ipaddress.IPv4Network(value['lan'],strict=False)
        if (spec.get('topologyLan')!=value['lanInterface'] or spec.get('peer')!=value['peerAddress']
                or source not in network or source in
                (network.network_address,network.broadcast_address,network.network_address+1)):
            raise ValueError('transport endpoint differs from the explicit upgrade fixture')
        return source
    ranges={'rig_lan1':'10.31.0.0/22','rig_lan2':'10.32.0.0/22','rig_lan3':'10.33.0.0/22'}
    name=spec.get('topologyLan')
    if name is not None and name not in ranges:raise ValueError('unknown isolated topology LAN')
    network=ipaddress.IPv4Network(ranges[name] if name is not None else '10.10.0.0/21')
    if (source not in network or source in [network.network_address,network.broadcast_address,network.network_address+1]
            or spec['peer'] != '10.64.0.1'):
        raise ValueError('transport endpoint is outside the isolated rig')
    return source


def exchange(spec):
    source = source_address(spec)
    payload = bytes.fromhex(spec['token'])
    if len(payload) != 24 or not payload.startswith(b'BMS5'):
        raise ValueError('unexpected correlation token')
    result = {'ip': str(source), 'elapsedClock': clock_name(), 'flows': {}}
    for protocol, kind in [('tcp', socket.SOCK_STREAM), ('udp', socket.SOCK_DGRAM)]:
        port = spec[protocol + 'Port']
        if type(port) is not int or not 1024 < port < 65536:
            raise ValueError('invalid private listener port')
        body = payload + protocol[0].encode()
        started = now()
        with socket.socket(socket.AF_INET, kind) as client:
            client.settimeout(8)
            client.bind((str(source), 0))
            client.connect((spec['peer'], port))
            client.sendall(body)
            if protocol == 'tcp':
                received = b''
                while len(received) < len(body):
                    part = client.recv(len(body) - len(received))
                    if not part:
                        raise RuntimeError('short TCP echo')
                    received += part
            else:
                received = client.recv(256)
            if received != body:
                raise RuntimeError(protocol + ' returned a different transaction')
            result['flows'][protocol] = {'source': client.getsockname(), 'target': client.getpeername(),
                                         'bytes': len(body), 'ms': (now() - started) * 1000}
    return result


if __name__ == '__main__':
    print(json.dumps(exchange(json.load(sys.stdin))))
