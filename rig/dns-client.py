#!/usr/bin/env python3
"""One real TCP/UDP DNS A exchange from a reference rig client namespace."""
import argparse
import json
import secrets
import socket
import struct


def take(sock, count):
    result = b''
    while len(result) < count:
        part = sock.recv(count-len(result))
        if not part:
            raise ValueError('short DNS TCP reply')
        result += part
    return result


def question(name):
    parts = [p.encode('ascii') for p in name.split('.')]
    if any(not 1 <= len(p) <= 63 for p in parts) or sum(len(p)+1 for p in parts) > 253:
        raise ValueError('invalid DNS question name')
    return b''.join(bytes([len(p)])+p for p in parts) + b'\0' + struct.pack('!HH', 1, 1)


def verify(answer, identifier, query, expected):
    if len(answer) < 12:
        raise ValueError('short DNS header')
    ident, flags, qd, an, _, _ = struct.unpack('!HHHHHH', answer[:12])
    if ident != identifier or not flags & 0x8000 or flags & 0x020f or qd != 1 or an != 1 or answer[12:12+len(query)] != query:
        raise ValueError('DNS transaction, question or result differs')
    offset = 12 + len(query)
    owner = query[:-4]
    if answer[offset:offset+2] == b'\xc0\x0c':
        offset += 2
    elif answer[offset:offset+len(owner)] == owner:
        offset += len(owner)
    else:
        raise ValueError('DNS answer owner differs from question')
    if offset+10 > len(answer): raise ValueError('short DNS resource record')
    kind, klass, _, size = struct.unpack('!HHIH', answer[offset:offset+10])
    if (kind != 1 or klass != 1 or size != 4
            or answer[offset+10:offset+14] != socket.inet_aton(expected)):
        raise ValueError('DNS response is not the expected A address')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('protocol', choices=['tcp', 'udp'])
    parser.add_argument('name')
    parser.add_argument('expected')
    args = parser.parse_args()
    query, identifier = question(args.name), secrets.randbelow(65536)
    payload = struct.pack('!HHHHHH', identifier, 0x0100, 1, 0, 0, 0) + query
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if args.protocol == 'tcp' else socket.SOCK_DGRAM) as sock:
        sock.settimeout(8)
        if args.protocol == 'tcp':
            sock.connect(('10.10.0.1', 53)); sock.sendall(struct.pack('!H', len(payload)) + payload)
            answer = take(sock, struct.unpack('!H', take(sock, 2))[0])
        else:
            sock.sendto(payload, ('10.10.0.1', 53)); answer, source = sock.recvfrom(4096)
            if source != ('10.10.0.1', 53): raise ValueError('wrong DNS response source')
        verify(answer, identifier, query, args.expected)
    print(json.dumps({'ok': True, 'protocol': args.protocol, 'name': args.name, 'answer': args.expected, 'bytes': len(answer)}))


if __name__ == '__main__': main()
