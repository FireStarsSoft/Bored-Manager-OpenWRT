"""Require the owned PPPoE peer's kernel data plane, not only CLI active state."""
import hashlib
import base64
import datetime as dt
import ipaddress
import json
import pathlib
import os
import re
import subprocess
import sys
import time

MAX_EVIDENCE_BYTES = 4 * 1024**2
GENERATION_BYTES = 256*1024
ECHO_OPTIONS = ('lcp-echo-interval','lcp-echo-failure','lcp-echo-timeout')


def echo_options(body):
    """Export allowlisted configured values only; omitted options remain unknown."""
    section=None;values={}
    for line in body.decode('utf-8').splitlines():
        line=line.strip()
        if not line or line.startswith(('#',';')):continue
        if re.fullmatch(r'\[[^\[\]]+\]',line):section=line[1:-1];continue
        if section!='ppp' or '=' not in line:continue
        name,value=line.split('=',1);name=name.strip()
        if name not in ECHO_OPTIONS:continue
        value=value.strip()
        if name in values or not re.fullmatch(r'[0-9]{1,10}',value) or int(value)>2**31-1:
            raise ValueError('echo option duplicated or unread; no configuration contents exported')
        values[name]=int(value)
    return {name:dict(present=name in values,value=values.get(name)) for name in ECHO_OPTIONS}


def generation_evidence(work,pid,sessions,*,proc=pathlib.Path('/proc'),sysnet=pathlib.Path('/sys/class/net')):
    """Bounded passive wire identities; duplicate MACs alone prove no collision."""
    from host_underlay import read_file,pppoe_rows
    result=dict(complete=False,acceptance=False,startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        source=str(proc/'thread-self/net/pppoe'),maximumReadBytes=GENERATION_BYTES,
        scope='filtered kernel SID/MAC/device observations; no CLI-to-wire session join or causality proof')
    try:
        config,pin=read_file(pathlib.Path(work)/'accel-ppp.conf',GENERATION_BYTES)
        result['config']=dict(sha256=pin['sha256'],bytes=pin['bytes'],echo=echo_options(config))
        reader_ns=os.readlink(proc/'thread-self/ns/net');peer_ns=os.readlink(proc/str(pid)/'ns/net')
        result['networkNamespace']=dict(reader=reader_ns,peer=peer_ns)
        if reader_ns!=peer_ns:raise ValueError('peer protocol namespace differs from reader')
        bridge=sysnet/'bmr-wan'
        if not (bridge/'bridge').is_dir():raise ValueError('private WAN bridge missing')
        ports=list((bridge/'brif').iterdir())
        if not ports or len(ports)>16 or any(not p.name.startswith('bmr-') for p in ports):
            raise ValueError('private WAN bridge ownership unread')
        def number(path):
            with path.open('rb') as stream:raw=stream.read(32)
            if not re.fullmatch(rb'[1-9][0-9]{0,9}\n?',raw):raise ValueError('private link index unread')
            return int(raw)
        parent=number(bridge/'ifindex')
        macs={r['calling-sid'].lower() for r in sessions if r.get('username')=='rig' and r.get('type')=='pppoe'
              and re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',r.get('calling-sid',''))}
        if not macs:raise ValueError('owned calling-sid MAC inventory missing')
        with (proc/'thread-self/net/pppoe').open('rb') as stream:body=stream.read(GENERATION_BYTES+1)
        result['readBytes']=len(body)
        if len(body)>GENERATION_BYTES:
            result['truncated']=True;raise ValueError('kernel PPPoE protocol read exceeds byte limit')
        result['rawSha256']=hashlib.sha256(body).hexdigest()
        rows=pppoe_rows(body.decode('ascii'));selected=[];owned={}
        for row in rows:
            name=row['device']
            if row['address'] not in macs or not (name=='bmr-wan' or re.fullmatch(r'bmr-wan\.(?:[1-5][0-9]{2}|60[01])',name)
                                                 and 101<=int(name.rsplit('.',1)[1])<=601):continue
            if name not in owned:
                index=number((sysnet/name)/'ifindex')
                if name!='bmr-wan' and number((sysnet/name)/'iflink')!=parent:
                    raise ValueError('private VLAN parent differs from WAN bridge')
                owned[name]=dict(ifindex=index,parentIndex=parent)
            selected.append(dict(sidHex=row['id'],sid=int(row['id'],16),mac=row['address'],device=name))
        result.update(rows=selected,ownedLinks=owned,totalParsedRows=len(rows),excludedRows=len(rows)-len(selected))
        if os.readlink(proc/'thread-self/ns/net')!=reader_ns or os.readlink(proc/str(pid)/'ns/net')!=peer_ns:
            raise ValueError('protocol namespace changed during capture')
        if read_file(pathlib.Path(work)/'accel-ppp.conf',GENERATION_BYTES)[1]!=pin:
            raise ValueError('peer config changed during generation capture')
        result['complete']=True
    except (Exception,KeyboardInterrupt) as error:
        result['error']=type(error).__name__+': '+str(error)[:512]
    finally:result['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat()
    return result


def save_evidence(record, evidence):
    """Best-effort private evidence; never replace the inspection's exception."""
    try:
        record['sourceSha256'] = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
        record['evidenceComplete'] = True
        record['truncatedSections'] = []
        encode = lambda value: (json.dumps(value, ensure_ascii=True, indent=2)+'\n').encode()
        body = encode(record)
        if len(body) > MAX_EVIDENCE_BYTES:
            record['evidenceComplete'] = False
            for name in ['raw', 'parsed', 'expectedIps', 'error', 'generation']:
                if name not in record:
                    continue
                original = encode(record[name])
                record[name] = dict(truncated=True, bytes=len(original), sha256=hashlib.sha256(original).hexdigest(),
                                    prefix=original[:64*1024].decode('ascii'))
                record['truncatedSections'].append(name)
                body = encode(record)
                if len(body) <= MAX_EVIDENCE_BYTES:
                    break
        if len(body) > MAX_EVIDENCE_BYTES:
            raise ValueError('peer evidence metadata exceeds the file ceiling')
        path = pathlib.Path(evidence['path'])
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(body)
        evidence.update(saved=True, complete=record['evidenceComplete'], read=record['read'],
                        bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), maximumBytes=MAX_EVIDENCE_BYTES)
        if 'generation' in record:evidence['generationComplete']=record['generation'].get('complete') is True
    except (Exception, KeyboardInterrupt) as error:
        evidence.update(saved=False, complete=False, writeError=type(error).__name__+': '+str(error))


def parse_sessions(text):
    lines = text.splitlines()
    if not lines:
        raise ValueError('empty PPPoE peer session listing')
    fields = [part.strip() for part in lines[0].split('|')]
    if not {'ifname', 'username', 'calling-sid', 'ip', 'type', 'state'} <= set(fields):
        raise ValueError('unrecognized PPPoE peer session header')
    rows = []
    for line in lines[1:]:
        if not line.strip() or re.fullmatch(r'[-+]+', line.strip()):
            continue
        values = [part.strip() for part in line.split('|')]
        if len(values) != len(fields):
            raise ValueError('malformed PPPoE peer session row')
        rows.append(dict(zip(fields, values)))
    return rows


def validate_peer_kernel(sessions, addresses, routes, expected_ips, *, upgrade_fixture=None):
    peer='10.64.0.1'
    if upgrade_fixture is not None:
        from upgrade_fixture import validate_environment
        value=validate_environment(upgrade_fixture);peer=value['peerAddress']
        pool=ipaddress.IPv4Network(value['peerPool'],strict=False)
        if len(expected_ips)!=2 or any(ipaddress.IPv4Address(ip) not in pool or
                ip in (str(pool.network_address),str(pool.broadcast_address),peer) for ip in expected_ips):
            raise ValueError('two exact upgrade peer-pool identities required')
    expected = set(expected_ips)
    if not expected or len(expected) != len(expected_ips):
        raise ValueError('guest PPP addresses are empty or duplicated')
    if len(sessions) != len(expected) or {row['ip'] for row in sessions} != expected:
        raise ValueError('peer sessions differ from guest PPP addresses')
    if len({row['ifname'] for row in sessions}) != len(sessions):
        raise ValueError('duplicate peer interface')
    by_name = {row['ifname']: row for row in addresses}
    by_ip = {}
    for route in routes:
        try:
            subnet = ipaddress.ip_network(route.get('dst', ''), strict=False)
        except ValueError:
            continue
        if subnet.version == 4 and subnet.prefixlen == 32:
            by_ip.setdefault(str(subnet.network_address), []).append(route)
    for session in sessions:
        name, address = session['ifname'], session['ip']
        if (not re.fullmatch(r'ppp[0-9]+', name) or session.get('username') != 'rig'
                or session.get('type') != 'pppoe' or session.get('state') != 'active'):
            raise ValueError('unexpected peer session: ' + name)
        link = by_name.get(name, {})
        if 'UP' not in link.get('flags', []) or not any(
                row.get('local') == peer and row.get('address', row.get('peer')) == address
                and row.get('prefixlen') == 32 for row in link.get('addr_info', [])):
            raise ValueError(f'peer {name} for {address} is not UP with its point-to-point address')
        if not any(row.get('dev') == name and not row.get('gateway')
                   and row.get('type', 'unicast') == 'unicast' for row in by_ip.get(address, [])):
            raise ValueError(f'peer {name} for {address} has no kernel return route')


def parse_kernel_routes(text):
    """Read real main-table /32 routes without a slow host-wide netlink dump."""
    lines = text.splitlines()
    if not lines or lines[0].split()[:4] != ['Iface', 'Destination', 'Gateway', 'Flags']:
        raise ValueError('unrecognized kernel route table')
    routes = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) != 11:
            raise ValueError('truncated kernel route row')
        try:
            destination, gateway, flags, mask = (int(fields[index], 16) for index in [1, 2, 3, 7])
            if not flags & 1 or mask != 0xffffffff:
                continue
            address = str(ipaddress.IPv4Address(destination.to_bytes(4, sys.byteorder)))
            via = str(ipaddress.IPv4Address(gateway.to_bytes(4, sys.byteorder)))
        except (ValueError, OverflowError) as error:
            raise ValueError('invalid kernel route values') from error
        route = {'dev': fields[0], 'dst': address, 'type': 'unreachable' if flags & 0x200 else 'unicast'}
        if gateway or flags & 2:
            route['gateway'] = via
        routes.append(route)
    return routes


def read_peer_state(expected_ips, work, *, evidence=None, upgrade_fixture=None):
    """Optional ``evidence={path, stage}`` receives artifact metadata, also on failure."""
    record = dict(schema=1, acceptance=False, read=False, expectedIps=expected_ips,
                  stage=evidence.get('stage', 'inspection') if evidence is not None else 'inspection',
                  startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), raw={}, parsed={})
    started = time.monotonic()
    if evidence is not None:record['generation']=dict(complete=False,error='generation capture not reached')
    try:
        return (inspect_peer(expected_ips, work, record) if upgrade_fixture is None else
                inspect_peer(expected_ips, work, record,upgrade_fixture=upgrade_fixture))
    except (Exception, KeyboardInterrupt) as error:
        record['error'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        if evidence is not None:
            record.update(finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(), elapsedSeconds=time.monotonic()-started)
            save_evidence(record, evidence)


def inspect_peer(expected_ips, work, record, *, upgrade_fixture=None):
    record['readStage'] = 'process-identity'
    root = pathlib.Path(work).resolve()
    if upgrade_fixture is not None:
        from upgrade_fixture import validate_environment
        upgrade_fixture=validate_environment(upgrade_fixture)
        if str(root)!=upgrade_fixture['work']:
            raise ValueError('dedicated upgrade peer working directory required')
    record['work'] = str(root)
    pid = int((root / 'accel-pppd.pid').read_text())
    record['pid'] = pid
    argv = pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    if not argv[0].endswith(b'/accel-pppd') or str(root / 'accel-ppp.conf').encode() not in argv:
        raise ValueError('owned PPPoE peer process is not running')
    cli = root / 'accel-ppp/build/accel-cmd/accel-cmd'

    def read(name, args):
        record['readStage'] = name+'-read'
        row = dict(argv=args)
        record['raw'][name] = row
        def output(key, value):
            data = value or b''
            row[key] = data.decode(errors='replace')
            try:
                data.decode()
            except UnicodeDecodeError:
                row[key+'Base64'] = base64.b64encode(data).decode('ascii')
        try:
            result = subprocess.run(args, input=b'', capture_output=True, check=True, timeout=20)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            output('stdout', error.stdout)
            output('stderr', error.stderr)
            row.update(exit=getattr(error, 'returncode', None), timedOut=isinstance(error, subprocess.TimeoutExpired))
            raise
        output('stdout', result.stdout)
        output('stderr', result.stderr)
        row.update(exit=result.returncode, timedOut=False)
        return result.stdout

    cli_args=([str(cli),'show','sessions'] if upgrade_fixture is None else
        [str(cli),'-4','-n','-H','127.0.0.1','-p',str(upgrade_fixture['peerCliPort']),'show','sessions'])
    raw = read('sessions', cli_args)
    record['readStage'] = 'sessions-parse'
    sessions = record['parsed']['sessions'] = parse_sessions(raw.decode())
    raw = read('addresses', ['ip', '-j', '-4', 'addr', 'show'])
    record['readStage'] = 'addresses-parse'
    addresses = record['parsed']['addresses'] = json.loads(raw)
    record['readStage'] = 'routes-read'
    record['raw']['routes'] = dict(source='/proc/net/route')
    raw = pathlib.Path('/proc/net/route').read_text()
    record['raw']['routes']['stdout'] = raw
    record['readStage'] = 'routes-parse'
    routes = record['parsed']['routes'] = parse_kernel_routes(raw)
    if 'generation' in record:
        try:record['generation']=generation_evidence(root,pid,sessions)
        except (Exception,KeyboardInterrupt) as error:
            record['generation']=dict(complete=False,error=type(error).__name__+': '+str(error)[:512])
    record['readStage'] = 'kernel-validation'
    if upgrade_fixture is None:validate_peer_kernel(sessions, addresses, routes, expected_ips)
    else:validate_peer_kernel(sessions, addresses, routes, expected_ips,upgrade_fixture=upgrade_fixture)
    record['readStage'] = 'process-recheck'
    if pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0') != argv:
        raise ValueError('peer process changed during inspection')
    record.update(read=True, readStage='complete')
    return {'read': True, 'sessions': len(sessions), 'pid': pid,
            'scope': 'owned peer interfaces, addresses and kernel main-table return routes; forwarding checked separately',
            'routeSource': '/proc/net/route',
            'sourceSha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
            'kernelPeers': sorted([row['ifname'], row['ip'], row['calling-sid']] for row in sessions)}
