"""Owned client namespaces for real TCP/UDP on the isolated DHCP wire rig.

The addresses and MACs must already have valid DHCP evidence. Namespace and
bridge ownership is persisted before creation; an interrupted creation stops
for inspection instead of adopting an unrelated or half-configured object.
"""
import ipaddress
import json
import pathlib
import re
import subprocess

def command_timeout(original):
    # The verified retirement codec is executed before rig enters sys.path.
    # Only actual fixture commands consume the opt-in phase module.
    from topology_phase_budget import command_timeout as selected_timeout
    return selected_timeout(original)


def client_identity(row, lan, topology_lan=None, *, boundary=False, upgrade_fixture=None):
    if upgrade_fixture is not None:
        if topology_lan is not None or boundary is not False:
            raise ValueError('upgrade client fixture cannot overlap topology or boundary modes')
        from upgrade_fixture import client_identity as upgrade_identity
        return upgrade_identity(row, lan, upgrade_fixture)
    mac = row.get('mac', '')
    if not re.fullmatch(r'02:42:39:00:[0-9a-f]{2}:[0-9a-f]{2}', mac):
        raise ValueError('not a DHCP wire client identity')
    index = int(mac.replace(':', '')[-4:], 16)
    address = ipaddress.IPv4Address(row.get('ip', ''))
    if type(boundary) is not bool or boundary and (topology_lan is not None or row != {'mac':'02:42:39:00:03:e9','ip':'10.10.7.250'}
                                                  or str(lan) != '10.10.0.1/21'):
        raise ValueError('boundary client must be the one declared isolated static IP')
    if topology_lan is not None:
        name = topology_lan.get('name', '')
        if not re.fullmatch(r'rig_lan[1-3]', name):
            raise ValueError('unknown isolated topology LAN')
        group = int(name[-1])
        if (topology_lan.get('bridge') != f'bmr-tlan{group}'
                or topology_lan.get('device') != f'br-lan.{30+group}'
                or topology_lan.get('gateway') != f'10.{30+group}.0.1'
                or topology_lan.get('prefix') != 22 or str(lan) != f'10.{30+group}.0.1/22'
                or not 1 <= index <= 1001):
            raise ValueError('topology LAN identity differs')
        slots = [i for i, client in enumerate(topology_lan['clients'])
                 if client.get('index') == index and client.get('mac') == mac]
        if len(slots) != 1 or address not in lan.network or address in (lan.ip, lan.network.network_address, lan.network.broadcast_address):
            raise ValueError('client is not declared in this topology LAN')
        planned = topology_lan['clients'][slots[0]]
        if planned.get('method') == 'dhcp':
            # dnsmasq chooses the actual address; the caller verifies its ACK
            # and current lease. The plan fixes identity and the pool, not the
            # order in which addresses are allocated.
            offset = int(address)-int(lan.network.network_address)
            if not 100 <= offset < 100+topology_lan['dhcpClients']:
                raise ValueError('DHCP address is outside the declared pool')
        elif planned.get('method') != 'static' or planned.get('address') != str(address):
            raise ValueError('static address differs from its declared binding')
        leaf = slots[0] // 300 + 1
        return {'schema': 2, 'index': index, 'namespace': f'bmr-t{group}c{index:04d}',
                'veth': f'bmr-t{group}v{index:04d}', 'bridge': f'bmr-t{group}l{leaf}',
                'uplink': f'bmr-t{group}u{leaf}', 'downlink': f'bmr-t{group}d{leaf}',
                'rootBridge': topology_lan['bridge'], 'mac': mac, 'ip': str(address),
                'prefix': lan.network.prefixlen, 'gateway': str(lan.ip)}
    if not 1 <= index <= (1001 if boundary else 1000) or address not in lan.network or address in (
            lan.ip, lan.network.network_address, lan.network.broadcast_address):
        raise ValueError('client is outside the supported isolated workload')
    group = (index - 1) // 400 + 1
    return {'schema': 1, 'index': index, 'namespace': f'bmr-s5c{index:04d}',
            'veth': f'bmr-s5v{index:04d}', 'bridge': f'bmr-s5l{group}',
            'uplink': f'bmr-s5u{group}', 'downlink': f'bmr-s5d{group}',
            'mac': mac, 'ip': str(address), 'prefix': lan.network.prefixlen,
            'gateway': str(lan.ip)}


def run(args):
    return subprocess.run(args, input=b'', capture_output=True, check=True, timeout=command_timeout(15)).stdout


def link(name, namespace=None, *, strict=False):
    inventory = ['ip'] + (['-n', namespace] if namespace else []) + ['-j', 'link', 'show']
    args = inventory + ['dev', name]
    p = subprocess.run(args, input=b'', capture_output=True, timeout=command_timeout(15))
    if p.returncode:
        if p.returncode == 1 and b'does not exist' in p.stderr:
            return None
        # A veth can disappear after ip resolves its name but before the
        # kernel handles RTM_GETLINK. Prove absence from a complete dump in
        # the same namespace; retain a recreated name for the caller's
        # ifindex check, and never turn other read errors into absence.
        if p.returncode in (1, 2) and b'RTNETLINK answers: No such device' in p.stderr:
            snapshot = subprocess.run(inventory, input=b'', capture_output=True, timeout=command_timeout(15))
            if snapshot.returncode or snapshot.stderr:
                raise RuntimeError('could not verify removed link: ' + snapshot.stderr.decode())
            rows = json.loads(snapshot.stdout)
            if (not isinstance(rows, list) or any(not isinstance(row, dict)
                    or not isinstance(row.get('ifname'), str) or not row['ifname']
                    or type(row.get('ifindex')) is not int or row['ifindex'] <= 0 for row in rows)
                    or len({row['ifname'] for row in rows}) != len(rows)):
                raise RuntimeError('ambiguous link inventory after removal')
            return next((row for row in rows if row['ifname'] == name), None)
        raise RuntimeError('could not inspect owned link: ' + p.stderr.decode())
    if strict and p.stderr:
        raise RuntimeError('unread owned link: ' + p.stderr.decode())
    values = json.loads(p.stdout)
    if len(values) != 1:
        raise RuntimeError('ambiguous link inventory')
    return values[0]


def marker(file, expected):
    if file.exists():
        old = json.loads(file.read_text())
        if old.get('identity') != expected or old.get('state') != 'ready':
            raise RuntimeError('ownership or incomplete creation requires inspection: ' + str(file))
        return False
    with file.open('x') as stream:
        json.dump({'identity': expected, 'state': 'creating'}, stream)
    return True


def ready(file, expected):
    file.write_text(json.dumps({'identity': expected, 'state': 'ready'}, indent=2) + '\n')


def ensure_leaf(identity, directory):
    names = {k: identity[k] for k in ['bridge', 'uplink', 'downlink']}
    root_bridge = identity.get('rootBridge', 'bmr-lan')
    if 'rootBridge' in identity: names['rootBridge'] = root_bridge
    file = directory / (names['bridge'] + '.json')
    create = marker(file, names)
    if create:
        if any(link(names[key]) is not None for key in ['bridge', 'uplink', 'downlink']):
            raise RuntimeError('refuse to adopt pre-existing unowned bridge or link')
        run(['ip', 'link', 'add', names['bridge'], 'type', 'bridge'])
        run(['ip', 'link', 'add', names['uplink'], 'type', 'veth', 'peer', 'name', names['downlink']])
        run(['ip', 'link', 'set', names['uplink'], 'master', root_bridge])
        run(['ip', 'link', 'set', names['downlink'], 'master', names['bridge']])
        for key in ['bridge', 'uplink', 'downlink']:
            run(['ip', 'link', 'set', names[key], 'up'])
    validate_leaf(identity)
    if create:
        ready(file, names)


def validate_leaf(identity, *, inspect=None):
    inspect = link if inspect is None else inspect
    names = {k: identity[k] for k in ['bridge', 'uplink', 'downlink']}
    root_bridge = identity.get('rootBridge', 'bmr-lan')
    if (inspect(names['uplink']).get('master') != root_bridge
            or inspect(names['downlink']).get('master') != names['bridge']
            or not (pathlib.Path('/sys/class/net') / names['bridge'] / 'bridge').is_dir()):
        raise RuntimeError('owned client bridge topology changed')
    ports = [p.name for p in (pathlib.Path('/sys/class/net') / names['bridge'] / 'brif').iterdir()]
    pattern = re.escape(identity['veth'][:-4]) + '[0-9]{4}'
    if any(p != names['downlink'] and not re.fullmatch(pattern, p) for p in ports):
        raise RuntimeError('client bridge has an unrelated port')


def ensure_client(row, lan, directory, topology_lan=None, *, boundary=False, upgrade_fixture=None):
    directory = pathlib.Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    identity = client_identity(row, lan, topology_lan, boundary=boundary, upgrade_fixture=upgrade_fixture)
    ensure_leaf(identity, directory)
    file = directory / (identity['namespace'] + '.json')
    create = marker(file, identity)
    ns, veth = identity['namespace'], identity['veth']
    if create:
        if pathlib.Path('/var/run/netns', ns).exists() or link(veth) is not None:
            raise RuntimeError('refuse to adopt an unowned namespace or veth')
        run(['ip', 'netns', 'add', ns])
        run(['ip', 'link', 'add', veth, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', ns])
        run(['ip', 'link', 'set', veth, 'master', identity['bridge']])
        run(['ip', 'link', 'set', veth, 'up'])
        run(['ip', '-n', ns, 'link', 'set', 'lo', 'up'])
        run(['ip', '-n', ns, 'link', 'set', 'eth0', 'address', identity['mac']])
        run(['ip', '-n', ns, 'addr', 'add', identity['ip'] + '/' + str(identity['prefix']), 'dev', 'eth0'])
        run(['ip', '-n', ns, 'link', 'set', 'eth0', 'up'])
        run(['ip', '-n', ns, 'route', 'add', 'default', 'via', identity['gateway'], 'dev', 'eth0'])
    validate_client(identity)
    if create:
        ready(file, identity)
    return identity


def validate_client(identity, *, inspect=None, read=None):
    inspect, read = link if inspect is None else inspect, run if read is None else read
    ns, veth = identity['namespace'], identity['veth']
    host, client = inspect(veth), inspect('eth0', ns)
    addresses = json.loads(read(['ip', '-n', ns, '-j', '-4', 'addr', 'show', 'dev', 'eth0']))
    routes = json.loads(read(['ip', '-n', ns, '-j', '-4', 'route', 'show', 'default']))
    if (host is None or client is None or host.get('master') != identity['bridge']
            or client.get('address') != identity['mac'] or 'UP' not in client.get('flags', [])
            or [(x['local'], x['prefixlen']) for one in addresses for x in one.get('addr_info', [])]
                != [(identity['ip'], identity['prefix'])]
            or len(routes) != 1 or routes[0].get('gateway') != identity['gateway'] or routes[0].get('dev') != 'eth0'):
        raise RuntimeError('client address/MAC/route no longer matches DHCP evidence')
    return host, client


def _existing_read(args):
    p = subprocess.run(args, input=b'', capture_output=True, check=True, timeout=command_timeout(15))
    if p.stderr:
        raise RuntimeError('unread retained fixture: '+p.stderr.decode())
    return p.stdout


def existing_client(row, lan, directory):
    """Validate one retained schema1 fixture without invoking any creator.

    Use the existing safe marker reader and the normal leaf/IP/MAC/route
    predicates. Extra ownership/PID fences apply only to this explicit mode.
    """
    import os, stat
    from types import SimpleNamespace
    directory = pathlib.Path(directory)
    identity = client_identity(row, lan)
    try:
        root = SimpleNamespace(directory=directory)
        root_pin = ReadyRetirementIO.root_stamp(root)
        names = {k: identity[k] for k in ['bridge', 'uplink', 'downlink']}
        pins = {}
        for name, expected in [(identity['bridge'], names), (identity['namespace'], identity)]:
            body, pins[name] = ReadyRetirementIO.marker_body(directory/(name+'.json'))
            if not _retirement_equal(json.loads(body), dict(identity=expected, state='ready')):
                raise ValueError('missing matching ready ownership: '+name)
        path = pathlib.Path('/var/run/netns')/identity['namespace']
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid)
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0:
            raise ValueError('expected owned regular namespace mount')
        fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW)
        try:
            opened = stamp(os.fstat(fd))
            if opened != stamp(before):
                raise ValueError('namespace opening identity drift')
            inspect = lambda name, namespace=None: link(name, namespace, strict=True)
            validate_leaf(identity, inspect=inspect)
            host, client = validate_client(identity, inspect=inspect, read=_existing_read)
            if (type(host.get('ifindex')) is not int or host['ifindex'] <= 0
                    or type(client.get('ifindex')) is not int or client['ifindex'] <= 0
                    or host.get('link_index') != client['ifindex']
                    or client.get('link_index') != host['ifindex']):
                raise ValueError('namespace and host veth are not reciprocal peers')
            if _existing_read(['ip', 'netns', 'pids', identity['namespace']]) != b'':
                raise ValueError('namespace contains processes or unread PID output')
            if stamp(path.lstat()) != opened or stamp(os.fstat(fd)) != opened:
                raise ValueError('namespace closing identity drift')
        finally:
            os.close(fd)
        for name, pin in pins.items():
            if ReadyRetirementIO.marker_body(directory/(name+'.json'))[1] != pin:
                raise ValueError('ready ownership marker changed: '+name)
        if ReadyRetirementIO.root_stamp(root) != root_pin:
            raise ValueError('ownership directory changed')
    except Exception as error:
        raise RuntimeError('existing-clients-only refuses '+identity['namespace']+
                           ': '+str(error)+'; inspect retained fixture; no automatic creation or repair') from error
    return identity


# Explicit ordinary maintenance of retained ready schema1 fixtures. Automatic
# ensure_client reuse/creation above remains unchanged.
def _retirement_need(ok, why):
    if not ok:
        raise ValueError('ready fixture retirement: ' + why)


def _retirement_equal(a, b):
    return json.dumps(a, sort_keys=True, separators=(',', ':'), allow_nan=False) == \
           json.dumps(b, sort_keys=True, separators=(',', ':'), allow_nan=False)


def retirement_identities(markers, fresh, lan):
    """Full1000+3 correspondence; an IP-only delta is not mutation authority."""
    wanted = {'bmr-s5c%04d' % i for i in range(1, 1001)} | {'bmr-s5l%d' % i for i in (1, 2, 3)}
    _retirement_need(type(markers) is dict and set(markers) == wanted, 'exact1000+3 marker membership')
    _retirement_need(type(fresh) is list and len(fresh) == 1000 and str(lan) == '10.10.0.1/21', 'full fresh DHCP scope')
    new = {}
    for row in fresh:
        identity = client_identity(row, lan)
        _retirement_need(identity['index'] not in new, 'duplicate fresh DHCP index')
        new[identity['index']] = identity
    _retirement_need(set(new) == set(range(1, 1001)) and len({v['ip'] for v in new.values()}) == 1000,
                     'complete unique fresh DHCP identities')
    old, affected = {}, []
    for index in range(1, 1001):
        name = 'bmr-s5c%04d' % index
        record = markers[name]
        _retirement_need(type(record) is dict and set(record) == {'identity', 'state'} and record['state'] == 'ready'
                         and type(record['identity']) is dict, 'trusted ready schema1 marker required')
        identity = record['identity']
        expected = client_identity({'mac': identity.get('mac'), 'ip': identity.get('ip')}, lan)
        _retirement_need(_retirement_equal(identity, expected) and identity['index'] == index, 'exact original schema1 identity')
        changed = [key for key in expected if not _retirement_equal(expected[key], new[index][key])]
        _retirement_need(changed in ([], ['ip']), 'only an original-to-fresh IP delta is permitted')
        old[index] = identity
        if changed:
            affected.append(index)
    _retirement_need(len({v['ip'] for v in old.values()}) == 1000, 'duplicate original namespace address')
    for group in (1, 2, 3):
        identity = dict(bridge='bmr-s5l%d' % group, uplink='bmr-s5u%d' % group, downlink='bmr-s5d%d' % group)
        _retirement_need(_retirement_equal(markers[identity['bridge']], dict(identity=identity, state='ready')),
                         'exact ready leaf identity')
    return dict(old=old, fresh=new, affected=affected)


RETIREMENT_RA_CONFIG = r"""
import { cursor } from 'uci';
let c = cursor();
if (c.load('network') !== true || c.load('dhcp') !== true) die('unread LAN RA configuration');
print(sprintf('%J\n', {
 ulaPrefix:c.get('network','globals','ula_prefix'),
 lanDevice:c.get('network','lan','device'), lanAddress:c.get('network','lan','ipaddr'),
 lanNetmask:c.get('network','lan','netmask'), ip6assign:c.get('network','lan','ip6assign'),
 ip6hint:c.get('network','lan','ip6hint'), ip6class:c.get('network','lan','ip6class'),
 dhcpInterface:c.get('dhcp','lan','interface'), ra:c.get('dhcp','lan','ra'),
 raSlaac:c.get('dhcp','lan','ra_slaac'), dhcpv6:c.get('dhcp','lan','dhcpv6'),
 raFlags:c.get('dhcp','lan','ra_flags')
}));
"""


def retirement_ra_context(status, config, route_text, boot, configs):
    """Bind the observed LAN /64 route to its current assigned prefix and RA config.

    A /60 assignment alone cannot choose one of its sixteen /64 subnets.
    The exact current br-lan route is mandatory; no client-derived prefix is used.
    """
    _retirement_need(type(status) is dict and status.get('up') is True
                     and status.get('pending') is False and status.get('available') is True
                     and status.get('device') == status.get('l3_device') == 'br-lan'
                     and status.get('proto') == 'static'
                     and status.get('ipv4-address') == [{'address':'10.10.0.1','mask':21}],
                     'current exact ready LAN runtime context')
    wanted={'ulaPrefix','lanDevice','lanAddress','lanNetmask','ip6assign','ip6hint','ip6class',
            'dhcpInterface','ra','raSlaac','dhcpv6','raFlags'}
    _retirement_need(type(config) is dict and set(config) == wanted
                     and config['lanDevice'] == 'br-lan' and config['lanAddress'] == '10.10.0.1'
                     and config['lanNetmask'] == '255.255.248.0' and config['dhcpInterface'] == 'lan'
                     and config['ra'] == 'server' and config['raSlaac'] == '1' and config['dhcpv6'] == 'server'
                     and config['raFlags'] == ['managed-config','other-config']
                     and type(config['ip6assign']) is str and re.fullmatch('[0-9]+',config['ip6assign'])
                     and 48 <= int(config['ip6assign']) <= 64,
                     'current explicit LAN RA/SLAAC server configuration')
    assignments=status.get('ipv6-prefix-assignment')
    _retirement_need(type(assignments) is list and len(assignments) == 1
                     and status.get('ipv6-prefix') == [] and status.get('ipv6-address') == [],
                     'one fully read assigned LAN ULA prefix')
    row=assignments[0]
    _retirement_need(type(row) is dict and type(row.get('mask')) is int
                     and row['mask'] == int(config['ip6assign']) and type(row.get('local-address')) is dict,
                     'assigned prefix mask/config correspondence')
    assigned=ipaddress.IPv6Network(str(row.get('address'))+'/'+str(row['mask']),strict=True)
    ula=ipaddress.IPv6Network(config['ulaPrefix'],strict=True)
    local=row['local-address'];router=ipaddress.IPv6Address(local.get('address',''))
    _retirement_need(ula.subnet_of(ipaddress.IPv6Network('fc00::/7')) and assigned.subnet_of(ula)
                     and type(local.get('mask')) is int and local['mask'] == row['mask'] and router in assigned,
                     'current ULA assignment/router address correspondence')
    _retirement_need(type(route_text) is str and route_text.endswith('\n')
                     and 0 < len(route_text.encode()) <= 2<<20,
                     'full bounded current router IPv6 route text')
    found=[];native_rows=set();linklocal=[]
    for line in route_text.splitlines():
        words=line.split()
        _retirement_need(words and words.count('dev') <= 1
                         and ('dev' not in words or words.index('dev')+1 < len(words)),
                         'malformed full IPv6 route row')
        if 'dev' not in words or words[words.index('dev')+1] != 'br-lan':continue
        _retirement_need(line not in native_rows,'duplicate current LAN IPv6 route')
        native_rows.add(line)
        _retirement_need(not any(v in words for v in ('default','via','nexthop','encap','onlink')),
                         'unknown LAN IPv6 forwarding route')
        if words[0] in ('local','multicast','anycast'):
            match=re.fullmatch(r'(local|multicast|anycast) ([^ ]+) dev br-lan table local\s+metric ([0-9]+)\s*',line)
            _retirement_need(match is not None,'unknown local LAN IPv6 route shape')
            kind,destination,metric=match[1],match[2],int(match[3])
            if kind == 'multicast':
                _retirement_need(destination == 'ff00::/8' and metric == 256,'unknown LAN multicast route')
            elif kind == 'anycast':
                _retirement_need(destination in (str(assigned.network_address),'fe80::') and metric == 0,
                                 'unknown LAN anycast route')
            else:
                address=ipaddress.IPv6Address(destination)
                _retirement_need((address == router or address.is_link_local) and metric == 0,
                                 'unknown local LAN IPv6 address route')
                if address.is_link_local:linklocal.append(str(address))
            continue
        match=re.fullmatch(r'([^ ]+) dev br-lan\s+metric ([0-9]+)\s*',line)
        _retirement_need(match is not None,'unknown assigned LAN IPv6 subnet route')
        prefix=ipaddress.IPv6Network(match[1],strict=True)
        if prefix == ipaddress.IPv6Network('fe80::/64'):
            _retirement_need(int(match[2]) == 256,'unknown LAN link-local subnet route')
            continue
        _retirement_need(prefix.prefixlen == 64 and prefix.subnet_of(assigned) and router in prefix
                         and int(match[2]) > 0,'exact observed LAN64 route/assigned prefix correspondence')
        found.append((str(prefix),int(match[2])))
    _retirement_need(len(found) == 1 and len(linklocal) == 1,'one exact observed current LAN64 route/linklocal identity')
    _retirement_need(type(boot) is str and boot and type(configs) is list and configs,
                     'current boot/config identity for RA context')
    return dict(bootId=boot,configs=configs,assignedPrefix=str(assigned),prefix=found[0][0],
                routerAddress=str(router),routerLinkLocal=linklocal[0],routeMetric=found[0][1],configuration=config)


def retirement_eui64(mac, prefix):
    raw=bytearray.fromhex(mac.replace(':',''))
    _retirement_need(len(raw) == 6,'exact MAC EUI64 input')
    raw[0] ^= 2
    suffix=bytes(raw[:3])+b'\xff\xfe'+bytes(raw[3:])
    return str(ipaddress.IPv6Address(int(ipaddress.IPv6Network(prefix).network_address)+int.from_bytes(suffix,'big')))


def retirement_dynamic_lifetimes(address):
    valid,preferred=address.get('valid_life_time'),address.get('preferred_life_time')
    _retirement_need(type(valid) is int and type(preferred) is int and 0 < preferred <= valid < 0xffffffff,
                     'typed finite preferred/valid dynamic IPv6 lifetimes')


def retirement_client_projection(value):
    """Only already validated SLAAC countdowns vary; complete raw rows stay retained."""
    import copy
    projected=copy.deepcopy(value)
    context=projected.get('ipv6Context')
    if context is None:return projected
    for row in projected['addresses']:
        for address in row['addr_info']:
            if address.get('family') == 'inet6' and address.get('scope') == 'global':
                retirement_dynamic_lifetimes(address)
                _retirement_need(address.get('dynamic') is True and address.get('mngtmpaddr') is True
                                 and address.get('prefixlen') == 64
                                 and ipaddress.IPv6Address(address['local']) in ipaddress.IPv6Network(context['prefix']),
                                 'validated dynamic SLAAC projection context')
                address['valid_life_time']='validated-SLAAC-countdown'
                address['preferred_life_time']='validated-SLAAC-countdown'
    for row in projected['ipv6Routes']:
        if 'expires' in row:
            _retirement_need(row.get('dst') == context['prefix'] and row.get('protocol') == 'kernel'
                             and row.get('dev') == 'eth0' and type(row['expires']) is int
                             and 0 < row['expires'] < 0xffffffff,'validated connected-route expiry projection')
            row['expires']='validated-kernel-route-countdown'
    return projected


def retirement_client_equal(first, second):
    return _retirement_equal(retirement_client_projection(first),retirement_client_projection(second))


def retirement_plan_equal(first, second):
    import copy
    values=[]
    for plan in (first,second):
        value=copy.deepcopy(plan)
        value['clients']={index:retirement_client_projection(row) for index,row in value['clients'].items()}
        values.append(value)
    return _retirement_equal(*values)


def retirement_created_pending(identity, sample, ipv6_context):
    """Validate a private pending-only projection; never publish it as proof."""
    import copy
    projected = copy.deepcopy(sample)
    pending = False
    for row in projected['addresses']:
        for address in row['addr_info']:
            flags = address.get('flags', [])
            _retirement_need(type(flags) is list and all(type(v) is str for v in flags),
                             'typed owned-create address flags')
            if 'tentative' in address:
                _retirement_need(type(address['tentative']) is bool, 'typed owned-create tentative flag')
            if not (address.get('tentative') is True or 'tentative' in flags):
                continue
            _retirement_need(row.get('ifname') == 'eth0' and address.get('family') == 'inet6'
                             and type(address.get('prefixlen')) is int and address['prefixlen'] == 64,
                             'only exact autogenerated owned IPv6 may settle')
            value = str(ipaddress.IPv6Address(address.get('local', '')))
            link_local = (address.get('scope') == 'link'
                          and value == retirement_eui64(identity['mac'], 'fe80::/64'))
            ula = (type(ipv6_context) is dict and address.get('scope') == 'global'
                   and address.get('dynamic') is True and address.get('mngtmpaddr') is True
                   and value == retirement_eui64(identity['mac'], ipv6_context['prefix']))
            _retirement_need(link_local or ula, 'unexpected tentative owned IPv6 address')
            address.pop('tentative', None)
            if 'flags' in address:
                address['flags'] = [v for v in flags if v != 'tentative']
            pending = True
    # Address and route reads are separate. A known original kernel prefix can
    # arrive between them before the global address appears in this snapshot.
    # Withhold only that exact transient row in this private pending projection;
    # all other predicates still pass the original oracle, and success below
    # requires a later, unmodified raw snapshot to pass the complete oracle.
    global6 = any(a.get('family') == 'inet6' and a.get('scope') == 'global'
                  for r in projected['addresses'] for a in r['addr_info'])
    if not global6 and type(ipv6_context) is dict and type(ipv6_context.get('prefix')) is str:
        candidates = [r for r in projected['ipv6_routes']
                      if r.get('dst') == ipv6_context.get('prefix')]
        if len(candidates) == 1:
            route = candidates[0]
            allowed = {'dst', 'dev', 'protocol', 'metric', 'flags', 'expires', 'pref', 'table', 'type'}
            exact = (set(route) <= allowed and route.get('dev') == 'eth0'
                     and route.get('protocol') == 'kernel'
                     and type(route.get('metric')) is int and route['metric'] == 256
                     and route.get('flags') == [] and route.get('pref') == 'medium'
                     and route.get('table') in (None, 'main')
                     and route.get('type') in (None, 'unicast')
                     and type(route.get('expires')) is int
                     and 0 < route['expires'] < 0xffffffff)
            if exact:
                projected['ipv6_routes'].remove(route)
                pending = True
    # All other address, MAC, route, process and native predicates must already
    # pass. A permanent/unknown failure is never caught and retried.
    retirement_client_value(identity, **projected, ipv6_context=ipv6_context)
    return pending


def retirement_settle_created(identity, read_sample, guard, deadline, ipv6_context,
                              *, clock=None, sleep=None, record=None):
    """Only owned-create DAD or exact sampling coherence may wait ten seconds."""
    import time
    clock = clock or time.monotonic
    sleep = sleep or time.sleep
    record = record if record is not None else {}
    until = min(deadline, clock()+10)
    record.update(complete=False, index=identity['index'], deadlineMonotonic=until, samples=[])
    native = None
    def within(label):
        if clock() >= until:
            raise TimeoutError('owned-create IPv6 settling deadline expired '+label)
    for attempt in range(51):
        within('before sample')
        guard()
        sample = read_sample()
        within('after sample')
        if native is None:
            native = dict(sample['namespace'])
        _retirement_need(_retirement_equal(sample['namespace'], native), 'owned-create namespace changed while settling')
        pending = retirement_created_pending(identity, sample, ipv6_context)
        record['samples'].append(dict(attempt=attempt+1, pending=pending, namespace=dict(native)))
        guard()
        within('after guard')
        if not pending:
            # Only the original, unmodified stable raw snapshot is returned.
            value = retirement_client_value(identity, **sample, ipv6_context=ipv6_context)
            record['complete'] = True
            return value
        sleep(min(.2, max(0, until-clock())))
    raise TimeoutError('owned-create IPv6 settling sample bound exhausted')


def retirement_client_value(identity, namespace, links, addresses, routes, pids, ipv6_routes, *, ipv6_context=None):
    """Interpret complete native rows; no name-only or fresh-IP adoption."""
    _retirement_need(type(namespace) is dict and set(namespace) == {'dev', 'ino', 'uid', 'gid', 'mode'}
                     and all(type(namespace[k]) is int for k in namespace)
                     and namespace['ino'] > 0 and namespace['uid'] == namespace['gid'] == 0,
                     'owned namespace native identity')
    _retirement_need(type(links) is list and len(links) == 2 and {r.get('ifname') for r in links} == {'lo', 'eth0'},
                     'exact namespace link membership')
    by_name = {r['ifname']: r for r in links}
    eth, lo = by_name['eth0'], by_name['lo']
    _retirement_need(type(eth.get('ifindex')) is int and eth['ifindex'] > 0
                     and type(eth.get('link_index')) is int and eth['link_index'] > 0
                     and eth.get('linkinfo', {}).get('info_kind') == 'veth'
                     and eth.get('address') == identity['mac'] and 'UP' in eth.get('flags', [])
                     and type(lo.get('ifindex')) is int and lo['ifindex'] > 0 and 'UP' in lo.get('flags', []),
                     'namespace veth/MAC/UP identity')
    _retirement_need(type(addresses) is list and {r.get('ifname') for r in addresses} == {'lo', 'eth0'}
                     and len(addresses) == 2, 'complete namespace address membership')
    addresses_by_name = {r['ifname']: r for r in addresses}
    global6=[]
    for name, row in addresses_by_name.items():
        _retirement_need(type(row.get('addr_info')) is list, 'unread namespace address rows')
        for address in row['addr_info']:
            _retirement_need(type(address) is dict and address.get('family') in ('inet', 'inet6'),
                             'unknown namespace address family')
            if address['family'] == 'inet6':
                value = ipaddress.IPv6Address(address.get('local', ''))
                _retirement_need(not any(address.get(k) for k in ('temporary','tentative','dadfailed','deprecated','secondary'))
                                 and type(address.get('flags',[])) is list
                                 and not set(address.get('flags',[])) & {'temporary','tentative','dadfailed','deprecated','secondary'},
                                 'unstable/temporary namespace IPv6 address')
                automatic=(name == 'lo' and str(value) == '::1' and address.get('prefixlen') == 128
                           or name == 'eth0' and value.is_link_local and address.get('prefixlen') == 64)
                if not automatic:
                    _retirement_need(type(ipv6_context) is dict and name == 'eth0'
                                     and address.get('prefixlen') == 64 and type(address.get('prefixlen')) is int
                                     and address.get('scope') == 'global' and address.get('dynamic') is True
                                     and address.get('mngtmpaddr') is True
                                     and str(value) == retirement_eui64(identity['mac'],ipv6_context['prefix'])
                                     and not any(address.get(k) for k in ('temporary','tentative','dadfailed','deprecated','secondary'))
                                     and not set(address.get('flags',[])) & {'temporary','tentative','dadfailed','deprecated','secondary'},
                                     'unknown namespace IPv6 address')
                    retirement_dynamic_lifetimes(address);global6.append(str(value))
                else:
                    _retirement_need(type(address.get('prefixlen')) is int,'typed automatic IPv6 prefix')
    _retirement_need(len(global6) <= 1,'duplicate dynamic namespace ULA address')
    actual = [(a.get('local'), a.get('prefixlen')) for a in addresses_by_name['eth0'].get('addr_info', [])
              if a.get('family') == 'inet']
    _retirement_need(actual == [(identity['ip'], identity['prefix'])], 'exact original address/prefix')
    loop = [(a.get('local'), a.get('prefixlen')) for a in addresses_by_name['lo'].get('addr_info', [])
            if a.get('family') == 'inet']
    _retirement_need(loop == [('127.0.0.1', 8)], 'original loopback address')
    _retirement_need(type(routes) is list and routes, 'complete IPv4 routes required')
    defaults = [r for r in routes if r.get('dst') == 'default']
    _retirement_need(len(defaults) == 1 and defaults[0].get('gateway') == identity['gateway']
                     and defaults[0].get('dev') == 'eth0', 'exact original default route')
    subnet = str(ipaddress.ip_interface(identity['ip'] + '/' + str(identity['prefix'])).network)
    permitted = {subnet, identity['ip'], str(ipaddress.ip_network(subnet).network_address),
                 str(ipaddress.ip_network(subnet).broadcast_address), '127.0.0.0/8', '127.0.0.1', '127.255.255.255'}
    seen = set()
    for row in routes:
        _retirement_need(type(row) is dict and row.get('dev') in ('eth0', 'lo'), 'unknown namespace route device')
        key = json.dumps(row, sort_keys=True, separators=(',', ':'))
        _retirement_need(key not in seen, 'duplicate namespace route')
        seen.add(key)
        if row.get('dst') != 'default':
            _retirement_need(row.get('protocol') == 'kernel' and row.get('dst') in permitted
                             and 'gateway' not in row and row.get('prefsrc') in (None, identity['ip'], '127.0.0.1'),
                             'unknown non-kernel/original namespace route')
        _retirement_need(not row.get('nexthops') and not row.get('encap') and not row.get('multipath'),
                         'unknown route forwarding extension')
    _retirement_need(type(pids) is list and pids == [], 'namespace contains processes')
    _retirement_need(type(ipv6_routes) is list, 'complete IPv6 route tables required')
    local6 = {name: {str(ipaddress.IPv6Address(a['local'])) for a in row['addr_info']
                    if a['family'] == 'inet6'} for name, row in addresses_by_name.items()}
    seen6 = set();connected6=0
    for row in ipv6_routes:
        _retirement_need(type(row) is dict and row.get('dev') in ('lo', 'eth0')
                         and row.get('protocol') == 'kernel'
                         and not any(k in row for k in ('gateway', 'nexthops', 'encap', 'multipath', 'via')),
                         'unknown IPv6 routing/forwarding context')
        dev, destination = row['dev'], row.get('dst')
        dynamic_connected=bool(global6) and destination == ipv6_context['prefix'] and dev == 'eth0'
        if dynamic_connected:
            connected6+=1
            _retirement_need(row.get('table') in (None,'main') and row.get('type') in (None,'unicast')
                             and type(row.get('expires')) is int and 0 < row['expires'] < 0xffffffff,
                             'typed original dynamic ULA connected route')
        automatic = (dynamic_connected or (destination == '::1' and dev == 'lo' and '::1' in local6['lo'])
                     or (destination == 'fe80::/64' and dev == 'eth0' and bool(local6['eth0']))
                     or (destination in local6[dev] and row.get('type') == 'local' and row.get('table') == 'local')
                     or (destination == 'ff00::/8' and row.get('type') == 'multicast' and row.get('table') == 'local'))
        _retirement_need(automatic, 'unknown non-original automatic IPv6 route')
        key = json.dumps(row, sort_keys=True, separators=(',', ':'))
        _retirement_need(key not in seen6, 'duplicate IPv6 route')
        seen6.add(key)
    _retirement_need(connected6 == len(global6),'exact dynamic ULA connected route membership')
    value=dict(namespace=namespace, links=links, addresses=addresses, routes=routes, pids=pids, ipv6Routes=ipv6_routes)
    if ipv6_context is not None:value['ipv6Context']=ipv6_context
    retirement_client_projection(value)
    return value


def retirement_protected_tree(current, baseline, absent):
    """Every retained bridge/peer/port stamp must survive exact client removal."""
    expected = dict(links={k: v for k, v in baseline['links'].items() if k not in absent},
                    ports={k: [v for v in values if v not in absent] for k, values in baseline['ports'].items()})
    _retirement_need(_retirement_equal(current, expected), 'protected full leaf/topology drift')


def prepare_ready_retirement(io, fresh):
    io.guard()
    if isinstance(io,ReadyRetirementIO):io.refresh_ipv6_context()
    markers, pins = io.markers()
    identities = retirement_identities(markers, fresh, io.lan)
    tree = io.tree(markers, identities['old'])
    clients = {}
    for index, identity in identities['old'].items():
        io.guard()
        clients[index] = io.client(identity, tree)
    again, closing = io.markers()
    _retirement_need(_retirement_equal(markers, again) and _retirement_equal(pins, closing), 'marker census closing drift')
    retirement_protected_tree(io.tree(markers, identities['old']), tree, set())
    io.guard()
    if isinstance(io,ReadyRetirementIO):io.refresh_ipv6_context()
    return dict(schema=1, phase='ready-retirement-plan', complete=True, context=json.loads(json.dumps(io.context, allow_nan=False)),
                identities=identities, markerPins=pins, tree=tree, clients=clients,
                scope='current trusted ready-fixture evidence; not a historical creation journal')


def execute_ready_retirement(io, fresh, prepared, save):
    """One explicit finite action set; first uncertainty stops without repair."""
    _retirement_need(type(prepared) is dict and prepared.get('phase') == 'ready-retirement-plan'
                     and prepared.get('complete') is True, 'pinned complete read-only plan required')
    # JSON object keys are strings. Decode only the three explicitly numbered
    # maps, rejecting mixed/unrecognized domains rather than weakening the
    # comparison or accepting an incomplete plan.
    import copy
    prepared = copy.deepcopy(prepared)
    for parent, key in ((prepared.get('identities', {}), 'old'),
                        (prepared.get('identities', {}), 'fresh'), (prepared, 'clients')):
        table = parent.get(key)
        _retirement_need(type(table) is dict, 'numbered plan map required')
        if all(type(k) is str for k in table):
            _retirement_need(set(table) == {str(i) for i in range(1, 1001)}, 'exact JSON numbered plan domain')
            table = {int(k): v for k, v in table.items()}
        _retirement_need(all(type(k) is int for k in table) and set(table) == set(range(1, 1001)),
                         'exact typed numbered plan domain')
        parent[key] = table
    before = prepare_ready_retirement(io, fresh)
    _retirement_need(retirement_plan_equal(before, prepared), 'full current census differs from pinned retirement plan')
    report = dict(schema=1, phase='ready-retirement', complete=False, before=before, actions=[],
                  retired=[], recreated=[], recoveryAttempted=False, guestProductWrites=False)
    save(report)
    absent = set()
    try:
        io.before_write()
        retirement_protected_tree(io.tree_remaining(before, absent), before['tree'], absent)
        # Delete every old-IP fixture before creating any new-IP fixture. DHCP
        # can permute addresses between MACs; a mixed old/new set can collide.
        for index in before['identities']['affected']:
            old = before['identities']['old'][index]
            io.guard()
            io.exact_old_tree(before, absent, old)
            io.marker(old, before['markerPins'][old['namespace']])
            _retirement_need(retirement_client_equal(io.client(old, before['tree']), before['clients'][index]),
                             'exact old namespace closing identity drift')
            entry = dict(index=index, old=old, fresh=before['identities']['fresh'][index],
                         state='delete-intent', namespace=before['clients'][index]['namespace'])
            report['actions'].append(entry)
            report['activeIndex'] = index
            save(report)
            io.delete(old)
            entry['state'] = 'delete-returned'
            save(report)
            io.wait_removed(old, before['tree']['links'][old['veth']]['ifindex'])
            entry['state'] = 'absence-proved'
            save(report)
            entry['archivedMarker'] = io.archive(old, before['markerPins'][old['namespace']])
            entry['state'] = 'retired'
            report['retired'].append(index)
            absent.add(old['veth'])
            save(report)
        retirement_protected_tree(io.tree_remaining(before, absent), before['tree'], absent)
        io.before_write()
        for index in report['retired']:
            io.guard()
            new = before['identities']['fresh'][index]
            entry = next(row for row in report['actions'] if row['index'] == index)
            report['activeIndex'] = index
            entry['state'] = 'recreate-intent'
            save(report)
            io.recreate(new)
            entry['state'] = 'recreated'
            report['recreated'].append(index)
            save(report)
        after = prepare_ready_retirement(io, fresh)
        _retirement_need(after['identities']['affected'] == [], 'fresh identity closure incomplete')
        for index in before['identities']['old']:
            name = before['identities']['old'][index]['namespace']
            if index not in report['retired']:
                _retirement_need(_retirement_equal(after['markerPins'][name], before['markerPins'][name])
                                 and retirement_client_equal(after['clients'][index], before['clients'][index]),
                                 'unaffected client changed')
        for name in ('bmr-s5l1', 'bmr-s5l2', 'bmr-s5l3'):
            _retirement_need(_retirement_equal(after['markerPins'][name], before['markerPins'][name]),
                             'leaf marker changed')
        for name, stamp in before['tree']['links'].items():
            if name not in {v['veth'] for v in before['identities']['old'].values()}:
                _retirement_need(_retirement_equal(after['tree']['links'].get(name), stamp), 'leaf baseline changed')
        io.before_write()
        report.update(after=after, complete=True)
    except BaseException as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
        try:
            save(report)
        except BaseException as secondary:
            error.add_note('retirement failure publication: ' + str(secondary))
        raise
    save(report)
    return report



class ReadyRetirementIO:
    """Existing leased LabSession/ReadCommands primitives, with no traffic leg."""
    def __init__(self, profile, out, lease, wire, wire_pin, backup, backup_pin, source_guard):
        import os, time, importlib.util
        from host_underlay import ReadCommands, host_identity, read_file
        from sampled_ubusd_queue import qemu_epoch
        from lab_session import LabSession
        self.profile, self.out, self.lease = profile, pathlib.Path(out), lease
        self.lan = ipaddress.ip_interface('10.10.0.1/21')
        self.directory = pathlib.Path(profile['rigRoot'])/'work/transport-clients'
        self.deadline = time.monotonic()+1800
        self.reader = ReadCommands(self.out/'host-raw', seconds=1800)
        self.reader.out.mkdir(mode=0o700)
        self.report = dict(schema=1, complete=False, target=profile['name'], ssh='127.0.0.1:2222',
                           guestProductWrites=False, trafficAttempted=False)
        (self.out/'guest').mkdir(mode=0o700)
        self.vm = LabSession(profile, self.out/'guest', self.report)
        self.guest_bytes = 0
        self.wire, self.wire_pin, self.backup, self.backup_pin = wire, wire_pin, backup, backup_pin
        self.source_guard = source_guard
        self.host_identity_stamp, self.qemu = host_identity(), qemu_epoch(profile)
        self.counter = 0
        self.context = dict(target=dict(name=profile['name'], host=profile['host'], port=profile['port'], role=profile['role']),
                            host=self.host_identity_stamp, qemu=self.qemu, wire=wire_pin, backup=backup_pin)
        spec = importlib.util.spec_from_file_location('_retirement_original_bridge', pathlib.Path(__file__).with_name('host-bridge-firewall.py'))
        self.bridge = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.bridge)
        spec = importlib.util.spec_from_file_location('_retirement_original_transport', pathlib.Path(__file__).with_name('transport-vm.py'))
        self.transport = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.transport)
        self.guard()
        self.opening = self.current()
        self.context.update(bootId=self.opening['bootId'], configs=self.opening['configs'])
        self.fresh = self.current_wire()
        self.verify_backup()
        self.ra_context=self.ipv6_context()
        self.context['ipv6']=self.ra_context
        self.archive_root = self.out/'retired-markers'
        self.archive_root.mkdir(mode=0o700)
        self.marker_root_stamp = self.root_stamp()
        _retirement_need(self.archive_root.stat().st_dev == self.marker_root_stamp[0],
                         'atomic retirement archive must share marker filesystem')
        self.guard()

    def guard(self):
        import time
        from host_underlay import host_identity, read_file
        from sampled_ubusd_queue import qemu_epoch
        from rig_runner import verify_target_lock
        _retirement_need(time.monotonic() < self.deadline, 'original1800-second operation deadline')
        verify_target_lock(self.profile, self.lease)
        self.source_guard()
        _retirement_need(host_identity() == self.host_identity_stamp and qemu_epoch(self.profile) == self.qemu, 'host/QEMU epoch drift')
        for pin in (self.wire_pin, self.backup_pin):
            _retirement_need(read_file(pin['path'], 8<<20)[1] == pin, 'pinned wire/backup input drift')
        if hasattr(self, 'marker_root_stamp'):
            _retirement_need(self.root_stamp() == self.marker_root_stamp, 'trusted marker physical root drift')

    def remote(self, label, argv, data=b'', cap=2<<20, seconds=15):
        import time
        import decision_session as ds
        self.guard()
        self.counter += 1
        record = dict(label=label)
        artifact_label = 'guest-%04d-%s' % (self.counter, label)
        self.report.setdefault('boundedGuestCommands', []).append(record)
        timeout = min(seconds, self.deadline-time.monotonic())
        command = 'umask 077; ulimit -t 20 && ulimit -v 65536 && exec '+ds.timed_command(argv, max(1, int(timeout*1000)))
        value = ds.bounded_command(self.vm.ssh+[command],
            timeout=timeout+3, stdout_cap=cap, stderr_cap=16384, input_bytes=data,
            out_dir=self.out, label=artifact_label, record=record)
        _retirement_need(record.get('state') == 'finished' and record.get('exit') == 0
                         and record.get('cleanup', {}).get('stopped') is True
                         and record.get('cleanup', {}).get('errors', []) == []
                         and record.get('remoteSystemReturns') == [0] and record.get('remoteDescendantsUnknown') is False
                         and not record.get('stdout', {}).get('truncated') and not record.get('stderr', {}).get('truncated'),
                         'closed bounded original guest command')
        _retirement_need(value['stderr'] == b'bm-decision-command rc=0\n', 'exact closed original guest command marker')
        self.guest_bytes += len(value['stdout'])+len(value['stderr'])
        _retirement_need(self.guest_bytes <= 32<<20, 'aggregate bounded guest raw bytes')
        return value['stdout']

    def call(self, label, obj, method='info', args=None):
        from host_underlay import decode
        return decode(self.remote(label, ['/bin/ubus', '-t', '5', 'call', obj, method, json.dumps(args or {}, separators=(',', ':'))]))

    def current(self):
        from sampled_ubusd_queue import CENSUS, UBUSD_SHA256, census_value
        census = census_value(self.remote('census', ['/usr/bin/ucode', '--', '-', self.profile['name'], UBUSD_SHA256], CENSUS.encode()), self.profile['name'])
        jobs = self.call('jobs', 'bm.agent', 'install_status')
        update = self.call('update', 'bm.agent', 'update_status')
        guard = self.call('guard', 'bm.agent', 'guard_status')
        info = self.call('info', 'bm.agent')
        _retirement_need(jobs.get('ok') is True and jobs.get('jobs') == [] and jobs.get('running') == ''
                         and update.get('job') is None and update.get('apkRunning') is False
                         and guard.get('armed') is False and info.get('backend') == 'ucode',
                         'current idle jobs/default ucode/unarmed guard')
        self.remote('native-off', ['/bin/sh', '-c', 'test -z "$(uci changes)" && test "$(uci get bm_agent.main.native)" = 0'], cap=16384)
        return dict(bootId=census['bootId'], configs=census['configs'], jobs=jobs, update=update, guard=guard)

    def current_wire(self):
        from dhcp_wire import verified_clients, active_leases
        body = self.remote('leases', ['/bin/sh', '-c', 'date +%s; cat /tmp/dhcp.leases']).decode().splitlines()
        _retirement_need(body and re.fullmatch('[0-9]+', body[0]), 'current lease clock')
        rows = verified_clients(self.wire, self.lan, self.opening['bootId'], 1000,
                                active_leases('\n'.join(body[1:]), int(body[0])))
        def inventory(obj, method, field, extra=None):
            found, total = [], None
            while len(found) < 5000:
                reply = self.call('inventory-'+field, obj, method, dict(extra or {}, offset=len(found), limit=500))
                page, total = self.transport.validate_page(reply, field, len(found), 500, total, method == 'sessions')
                found.extend(page)
                if len(found) == total:
                    return found
            raise ValueError('ready fixture retirement: incomplete paginated workload')
        sessions = inventory('bm.pppoe', 'sessions', 'sessions')
        assignments = inventory('bm.wanbind', 'assignments', 'assignments', {'instance': 'rig_clients'})
        by_wan = {x['section']: x for x in sessions}; by_ip = {x['ip']: x for x in assignments}
        _retirement_need(len(sessions) == len(by_wan) == 500 and len(assignments) == len(by_ip) == 1000, 'full500/1000 unique workload')
        for row in rows:
            binding = by_ip.get(row['ip'], {}); wan = by_wan.get(binding.get('wan'), {})
            _retirement_need(binding.get('mac') == row['mac'] and binding.get('wanStatus') == 'bound'
                             and wan.get('status') == 'up' and binding.get('wanIp') == wan.get('ip'), 'current full assignment/WAN correspondence')
        self.report['currentLeaseClock'] = int(body[0])
        self.reference_state()  # unchanged full read-only kernel/mapping proof; never traffic
        return rows

    def reference_state(self):
        from types import SimpleNamespace
        from scale_state import ReferenceState
        from network_recovery import kernel_proof
        outer = self
        class ExistingReadOnlySession:
            out = outer.out
            def run(self, label, command, data=b'', timeout=20, expected=None):
                body = outer.remote('reference', ['/bin/sh', '-c', command], data,
                                    cap=2<<20, seconds=min(timeout, 20))
                return SimpleNamespace(returncode=0, stdout=body, stderr=b'')
        state = ReferenceState(ExistingReadOnlySession(), 500, 1000, compact=True).read('retirement-reference')
        kernel_proof(state['snapshot'], state['snapshot'], state['inventory'], state['inventory'],
                     require_recreated=False, allow_remap=False)
        if hasattr(self, 'reference_opening'):
            first = self.reference_opening
            kernel_proof(first['snapshot'], state['snapshot'], first['inventory'], state['inventory'],
                         require_recreated=False, allow_remap=False)
        else:
            self.reference_opening = state
        return state


    def verify_backup(self):
        import time, shlex
        from package_idle_upgrade import file_program
        from host_underlay import decode
        b = self.backup
        _retirement_need(b.get('complete') is True and b.get('backupVerified') is True and b.get('serialVerified') is True
                         and b.get('sourceInputsUnchanged') is True and b.get('allCommandsClosed') is True
                         and b.get('opening', {}).get('bootId') == self.opening['bootId']
                         and _retirement_equal(b['opening']['configs'], self.opening['configs']),
                         'verified same-boot complete actual backup/configuration witness')
        remote = b.get('remote')
        _retirement_need(type(remote) is str and re.fullmatch('/tmp/bm-rig-transition-[0-9]+', remote), 'owned backup kit path')
        expected = b.get('kitFileRows')
        _retirement_need(type(expected) is list and len(expected) == 2
                         and {r.get('path') for r in expected} == {(remote+'/backup.tar')[1:], (remote+'/switch.sh')[1:]},
                         'exact original backup kit membership')
        actual = decode(self.remote('backup-kit', ['/usr/bin/ucode', '--', '-'], file_program([r['path'] for r in expected])))
        _retirement_need(_retirement_equal(actual, expected), 'actual backup kit native/body drift')
        script = b.get('kitScriptSha256')
        _retirement_need(type(script) is str and re.fullmatch('[a-f0-9]{64}', script), 'backup script pin')
        command = 'test "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 && test "$(cat /proc/sys/kernel/random/boot_id)" = '+self.opening['bootId']+' && echo "'+script+'  '+remote+'/switch.sh" | sha256sum -c - && sh '+remote+'/switch.sh verify'
        self.vm.console(command, 'retirement-backup-verify', seconds=min(180, max(.01, self.deadline-time.monotonic())), max_bytes=65536)
        self.guard()

    def ipv6_context(self):
        from host_underlay import decode
        from sampled_ubusd_queue import CENSUS, UBUSD_SHA256, census_value
        def current(label):
            value=census_value(self.remote(label,['/usr/bin/ucode','--','-',self.profile['name'],UBUSD_SHA256],
                                          CENSUS.encode()),self.profile['name'])
            _retirement_need(value['bootId'] == self.opening['bootId']
                             and _retirement_equal(value['configs'],self.opening['configs']),
                             'fresh LAN RA context boot/config identity drift')
            return value
        before=current('LAN-RA-census-opening')
        status=self.call('LAN-RA-runtime','network.interface.lan','status')
        config=decode(self.remote('LAN-RA-configuration',['/usr/bin/ucode','--','-'],RETIREMENT_RA_CONFIG.encode()))
        routes=self.remote('LAN-RA-full-IPv6-routes',['/bin/sh','-c','ip -6 route show table all']).decode()
        after=current('LAN-RA-census-closing')
        _retirement_need(_retirement_equal(before,after),'fresh LAN RA census closing drift')
        return retirement_ra_context(status,config,routes,before['bootId'],before['configs'])

    def refresh_ipv6_context(self):
        current=self.ipv6_context()
        _retirement_need(_retirement_equal(current,self.ra_context),'current LAN RA/prefix/boot/config drift')

    def before_write(self):
        self.guard()
        _retirement_need(_retirement_equal(self.current(), self.opening), 'current target/config/jobs guard drift')
        _retirement_need(_retirement_equal(self.current_wire(), self.fresh), 'fresh ACK/mapping drift')
        self.verify_backup()
        self.refresh_ipv6_context()

    def root_stamp(self):
        import os, stat
        from host_underlay import path_no_links
        path_no_links(self.directory)
        s = self.directory.lstat()
        _retirement_need(stat.S_ISDIR(s.st_mode) and s.st_uid == s.st_gid == 0 and stat.S_IMODE(s.st_mode) == 0o700,
                         'trusted root-owned0700 physical marker directory')
        return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid]

    def markers(self):
        from host_underlay import read_file, decode
        self.root_stamp()
        names = sorted(p.name for p in self.directory.iterdir())
        wanted = sorted(['bmr-s5c%04d.json' % i for i in range(1, 1001)]+['bmr-s5l%d.json' % i for i in (1, 2, 3)])
        _retirement_need(names == wanted, 'complete exact1000+3 trusted marker directory')
        values, pins = {}, {}
        for name in names:
            path = self.directory/name
            raw, pin = self.marker_body(path)
            s = path.lstat()
            _retirement_need(s.st_uid == s.st_gid == 0 and s.st_nlink == 1 and not s.st_mode & 0o022,
                             'owned regular single-link non-writable marker')
            values[name[:-5]], pins[name[:-5]] = decode(raw), pin
        _retirement_need(sorted(p.name for p in self.directory.iterdir()) == names, 'marker membership closing drift')
        self.root_stamp()
        return values, pins

    @staticmethod
    def marker_body(path):
        from host_underlay import read_file
        stamp = lambda s: [s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
                            s.st_size, s.st_mtime_ns, s.st_ctime_ns]
        first = stamp(path.lstat())
        body, pin = read_file(path, 16384)
        _retirement_need(first == stamp(path.lstat()) and first[3] == 1
                         and first[4] == first[5] == 0 and not first[2] & 0o022,
                         'full owned marker native/body attachment')
        return body, dict(pin, native=first)

    def _host_tree(self):
        from host_underlay import decode
        links, addresses, ports = [], [], {}
        for bridge in ('bmr-lan', 'bmr-s5l1', 'bmr-s5l2', 'bmr-s5l3'):
            links += decode(self.host(['-d', '-j', 'link', 'show', 'dev', bridge], 2<<20))
            links += decode(self.host(['-d', '-j', 'link', 'show', 'master', bridge], 2<<20))
            addresses += decode(self.host(['-j', 'addr', 'show', 'dev', bridge], 2<<20))
            ports[bridge] = sorted(p.name for p in (pathlib.Path('/sys/class/net')/bridge/'brif').iterdir())
        return links, addresses, ports

    def tree(self, markers, identities):
        links, addresses, ports = self._host_tree()
        return self.bridge.owned_topology(links, addresses, ports, markers, list(identities.values()))

    def tree_remaining(self, before, absent):
        links, addresses, ports = self._host_tree()
        _retirement_need(len(addresses) == 4 and {r.get('ifname') for r in addresses} ==
                         {'bmr-lan', 'bmr-s5l1', 'bmr-s5l2', 'bmr-s5l3'}
                         and all(r.get('ifindex') == before['tree']['links'][r['ifname']]['ifindex']
                                 and type(r.get('addr_info')) is list
                                 and not any(a.get('family') == 'inet' for a in r['addr_info'])
                                 for r in addresses), 'protected full bridge addresses/indices')
        names = {x['ifname'] for x in links}
        expected = set(before['tree']['links'])-absent
        _retirement_need(names == expected and len(names) == len(links), 'protected full host link membership')
        kept = {r['ifname']: self.bridge.link_stamp(r) for r in links}
        for bridge, members in ports.items():
            _retirement_need(set(members) == {n for n in before['tree']['ports'][bridge] if n not in absent},
                             'protected full bridge port membership')
        return dict(links=kept, ports=ports)

    def exact_old_tree(self, before, absent, old):
        # Full sysfs membership/indices are read afresh. The complete JSON
        # graph is retained at phase boundaries; it is not copied thousands
        # of times into the original bounded raw-evidence budget.
        expected = before['tree']
        for bridge, members in expected['ports'].items():
            actual = sorted(p.name for p in (pathlib.Path('/sys/class/net')/bridge/'brif').iterdir())
            _retirement_need(actual == [name for name in members if name not in absent],
                             'per-action complete bridge membership drift')
        for name, stamp in expected['links'].items():
            if name in absent:
                _retirement_need(not pathlib.Path('/sys/class/net', name).exists(), 'retired link reappeared')
            else:
                value = pathlib.Path('/sys/class/net', name, 'ifindex').read_text()
                _retirement_need(re.fullmatch('[1-9][0-9]*\n', value) is not None
                                 and int(value) == stamp['ifindex'], 'per-action complete link index drift')
        from host_underlay import decode
        for name in expected['links']:
            if re.fullmatch('bmr-s5v[0-9]{4}', name) and name != old['veth']:
                continue
            if name in absent:
                continue
            rows = decode(self.host(['-d', '-j', 'link', 'show', 'dev', name], 16384))
            _retirement_need(type(rows) is list and len(rows) == 1
                             and self.bridge.link_stamp(rows[0]) == expected['links'][name],
                             'per-action protected leaf/old-veth identity drift')

    def host(self, args, cap=2<<20):
        self.counter += 1
        return self.reader.read('retire-%06d' % self.counter, [self.reader.tool('ip'), *args], cap)

    def marker(self, old, expected):
        _retirement_need(self.marker_body(self.directory/(old['namespace']+'.json'))[1] == expected, 'old marker native/body drift')

    def client_sample(self, old, tree):
        import os, stat
        from host_underlay import decode
        path = pathlib.Path('/var/run/netns')/old['namespace']
        _retirement_need(not path.is_symlink(), 'linked namespace entry')
        s = path.lstat()
        _retirement_need(stat.S_ISREG(s.st_mode), 'regular namespace mount')
        fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW)
        try:
            native = lambda st: dict(dev=st.st_dev, ino=st.st_ino, uid=st.st_uid, gid=st.st_gid, mode=st.st_mode)
            opened = native(os.fstat(fd))
            _retirement_need(opened == native(s), 'namespace FD opening identity drift')
            links = decode(self.host(['-n', old['namespace'], '-d', '-j', 'link', 'show']))
            addresses = decode(self.host(['-n', old['namespace'], '-j', 'addr', 'show']))
            routes = decode(self.host(['-n', old['namespace'], '-j', '-4', 'route', 'show', 'table', 'all']))
            routes6 = decode(self.host(['-n', old['namespace'], '-j', '-6', 'route', 'show', 'table', 'all']))
            pids_raw = self.host(['netns', 'pids', old['namespace']], 16384)
            _retirement_need(pids_raw == b'', 'namespace contains processes or unread PID output')
            eth = next(r for r in links if r['ifname'] == 'eth0')
            host = tree['links'].get(old['veth'], {})
            host_rows = decode(self.host(['-d', '-j', 'link', 'show', 'dev', old['veth']], 16384))
            _retirement_need(type(host_rows) is list and len(host_rows) == 1
                             and self.bridge.link_stamp(host_rows[0]) == host,
                             'current exact original host-veth identity drift')
            _retirement_need(host.get('ifindex') == eth.get('link_index') and host.get('link_index') == eth.get('ifindex')
                             and host.get('master') == old['bridge'], 'reciprocal old namespace/veth/master identity')
            _retirement_need(native(path.lstat()) == opened == native(os.fstat(fd)), 'namespace FD/path closing identity drift')
            return dict(namespace=opened, links=links, addresses=addresses, routes=routes, pids=[], ipv6_routes=routes6)
        finally:
            os.close(fd)

    def client(self, old, tree):
        return retirement_client_value(old, **self.client_sample(old, tree), ipv6_context=self.ra_context)

    def settled_created_client(self, identity, tree, marker_pin):
        import time
        until = min(self.deadline, time.monotonic()+10)
        original_reader_deadline = self.reader.deadline
        self.reader.deadline = min(original_reader_deadline, until)
        record = {}
        self.report.setdefault('ownedClientSettling', []).append(record)
        def owned_guard():
            self.guard()
            self.marker(identity, marker_pin)
        try:
            return retirement_settle_created(identity, lambda: self.client_sample(identity, tree),
                owned_guard, until, self.ra_context, record=record)
        finally:
            self.reader.deadline = original_reader_deadline

    def delete(self, old):
        self.host(['netns', 'delete', old['namespace']], 16384)

    def wait_removed(self, old, host_index):
        from topology_clients import wait_removed
        wait_removed(old['namespace'], old['veth'], host_index)  # original10s default, unchanged

    def archive(self, old, expected):
        import os
        from host_underlay import read_file
        path = self.directory/(old['namespace']+'.json')
        destination = self.archive_root/path.name
        self.marker(old, expected)
        _retirement_need(not destination.exists() and not destination.is_symlink()
                         and not pathlib.Path('/var/run/netns', old['namespace']).exists() and link(old['veth']) is None,
                         'absence and exclusive archive destination required')
        body, pin = self.marker_body(path)
        _retirement_need(pin == expected, 'archive immediate old marker drift')
        self.marker(old, expected)
        _retirement_need(not pathlib.Path('/var/run/netns', old['namespace']).exists() and link(old['veth']) is None, 'pre-retirement absence drift')
        # Atomically capture the attachment, then verify the captured inode.
        # Never unlink a path after a check: a replacement between those two
        # operations could otherwise be destroyed. Any captured mismatch is
        # retained in the private archive and stops before fresh recreation.
        os.rename(path, destination)
        archived, moved = self.marker_body(destination)
        _retirement_need(archived == body and moved['bytes'] == expected['bytes']
                         and moved['sha256'] == expected['sha256']
                         and moved['identity'] == expected['identity']
                         and moved['native'][:8] == expected['native'][:8],
                         'captured marker is not the exact original inode/body')
        _retirement_need(not path.exists() and not path.is_symlink(), 'old marker retirement incomplete')
        return moved

    def recreate(self, fresh):
        import os
        _retirement_need(not os.path.lexists(self.directory/(fresh['namespace']+'.json'))
                         and not os.path.lexists('/var/run/netns/'+fresh['namespace']) and link(fresh['veth']) is None,
                         'fresh recreation requires proved marker/namespace/veth absence')
        ensure_client({'mac': fresh['mac'], 'ip': fresh['ip']}, self.lan, self.directory)
        body, marker_pin = self.marker_body(self.directory/(fresh['namespace']+'.json'))
        _retirement_need(json.loads(body) == dict(identity=fresh, state='ready'), 'new ready marker before settling')
        from host_underlay import decode
        rows = decode(self.host(['-d','-j','link','show','dev',fresh['veth']],16384))
        _retirement_need(type(rows) is list and len(rows) == 1, 'new owned host-veth before settling')
        tree = dict(links={fresh['veth']: self.bridge.link_stamp(rows[0])})
        self.settled_created_client(fresh, tree, marker_pin)



def _retirement_sources(root, manifest):
    # Same captured-manifest/full FD/body/native/no-bytecode membership guard
    # used by the existing backup setup tool; no rig import precedes it.
    import os, stat, hashlib
    _retirement_need(type(manifest) is dict and 0 < len(manifest) <= 4000, 'full source manifest')
    pins = {}
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
                        s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    for name, wanted in manifest.items():
        rel = pathlib.PurePosixPath(name)
        _retirement_need(type(name) is str and not rel.is_absolute() and '..' not in rel.parts
                         and type(wanted) is str and re.fullmatch('[a-f0-9]{64}', wanted), 'source manifest member')
        path = root/name; parents = list(path.parents)
        _retirement_need(all(not p.is_symlink() and p.is_dir() for p in parents), 'source linked ancestry')
        before = path.lstat()
        _retirement_need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= 32<<20
                         and not path.is_symlink(), 'source regular single-link bounded body')
        with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK), 'rb') as f:
            _retirement_need(stamp(os.fstat(f.fileno())) == stamp(before), 'source opening FD')
            body = f.read((32<<20)+1)
            _retirement_need(len(body) == before.st_size and hashlib.sha256(body).hexdigest() == wanted
                             and stamp(os.fstat(f.fileno())) == stamp(before), 'source full body/FD closing')
        _retirement_need(stamp(path.lstat()) == stamp(before)
                         and all(not p.is_symlink() and p.is_dir() for p in parents), 'source attachment closing')
        pins[name] = dict(sha256=wanted, bytes=len(body), native=list(stamp(before)))
    expected = {n for n in manifest if n.startswith('rig/')}
    directories = {'rig'}
    for name in expected:
        directories.update(str(p) for p in pathlib.PurePosixPath(name).parents if str(p) not in ('.', ''))
    actual, actual_dirs = set(), set()
    def unread(error): raise error
    for parent, dirs, files in os.walk(root/'rig', followlinks=False, onerror=unread):
        base = pathlib.Path(parent); actual_dirs.add(base.relative_to(root).as_posix())
        _retirement_need(not base.is_symlink() and all(not (base/n).is_symlink() for n in dirs), 'source linked import directory')
        for name in files: actual.add((base/name).relative_to(root).as_posix())
    _retirement_need(actual == expected and actual_dirs == directories, 'full rig membership/no bytecode or package extras')
    return pins


def _retirement_json_bounded(value, cap, *, sort_keys=True):
    """Bound canonical UTF-8 while encoding, before retaining a large JSON body."""
    encoder=json.JSONEncoder(ensure_ascii=False,sort_keys=sort_keys,separators=(',', ':'),allow_nan=False)
    result=bytearray()
    for text in encoder.iterencode(value):
        chunk=text.encode('utf-8')
        _retirement_need(len(result)+len(chunk)+1 <= cap,'bounded retirement JSON bytes')
        result.extend(chunk)
    result.extend(b'\n')
    return bytes(result)


def _retirement_plan_domain(plan):
    fields={'schema','phase','complete','context','identities','markerPins','tree','clients','scope'}
    _retirement_need(type(plan) is dict and set(plan)==fields and type(plan['schema']) is int
                     and plan['schema']==1 and plan['phase']=='ready-retirement-plan' and plan['complete'] is True,
                     'exact complete retirement plan artifact domain')
    _retirement_need(type(plan['context']) is dict and type(plan['clients']) is dict
                     and type(plan['identities']) is dict and set(plan['identities'])=={'old','fresh','affected'},
                     'typed retirement plan tables')
    count=len(plan['clients'])
    _retirement_need(count>0,'nonempty numbered retirement artifact')
    for rows in (plan['clients'],plan['identities']['old'],plan['identities']['fresh']):
        _retirement_need(type(rows) is dict and len(rows)==count
                         and (all(type(k) is int and 1<=k<=count for k in rows)
                              or all(type(k) is str and re.fullmatch('[1-9][0-9]*',k) is not None
                                     and len(k)<=len(str(count)) and 1<=int(k)<=count for k in rows)),
                         'consistent complete numbered retirement artifact slots')
    _retirement_need(all(type(v) is dict for v in plan['clients'].values()),'typed retirement client artifact slots')
    _retirement_need(type(plan['identities']['affected']) is list
                     and all(type(i) is int and 1<=i<=count for i in plan['identities']['affected'])
                     and len(set(plan['identities']['affected']))==len(plan['identities']['affected']),
                     'typed unique affected artifact slots')
    return count


def _retirement_ref_slots(value, path=(), count=0):
    if type(value) is dict:
        for key,item in value.items():
            if key=='ipv6Contexts':
                _retirement_need(path==(),'context pool only at wire root')
            if key=='ipv6ContextRef':
                _retirement_need(path==('plan','context')
                                 or len(path)==3 and path[:2]==('plan','clients')
                                 and type(path[2]) is str and re.fullmatch('[1-9][0-9]*',path[2]) is not None
                                 and len(path[2])<=len(str(count)) and 1<=int(path[2])<=count,
                                 'context reference only at exact wire slot')
            _retirement_ref_slots(item,path+(key,),count)
    elif type(value) is list:
        for index,item in enumerate(value):_retirement_ref_slots(item,path+(index,),count)


def _retirement_wire_parts(wire):
    """Validate and size the expanded plain shape before copying pooled context."""
    import hashlib
    _retirement_need(type(wire) is dict and set(wire)=={'schema','format','plan','ipv6Contexts'}
                     and type(wire['schema']) is int and wire['schema']==1
                     and wire['format']=='ready-retirement-context-pool-v1', 'exact retirement wire envelope')
    plan=wire['plan'];count=_retirement_plan_domain(plan);_retirement_ref_slots(wire,count=count)
    pool=wire['ipv6Contexts'];context=plan['context']
    _retirement_need(type(pool) is dict and len(pool)==1 and 'ipv6' not in context
                     and type(context.get('ipv6ContextRef')) is str,'one typed shared retirement context')
    reference=context['ipv6ContextRef']
    _retirement_need(re.fullmatch('[0-9a-f]{64}',reference) is not None and set(pool)=={reference},
                     'no unknown or unused retirement context pool entry')
    shared=pool[reference]
    _retirement_need(type(shared) is dict and set(shared)=={'bootId','configs','assignedPrefix','prefix',
                     'routerAddress','routerLinkLocal','routeMetric','configuration'},'exact shared RA context shape')
    shared_raw=_retirement_json_bounded(shared,8<<20)[:-1]
    _retirement_need(hashlib.sha256(shared_raw).hexdigest()==reference,'canonical retirement context SHA mismatch')
    clients={}
    for index,value in plan['clients'].items():
        _retirement_need('ipv6Context' not in value and type(value.get('ipv6ContextRef')) is str
                         and value['ipv6ContextRef']==reference,'missing or mixed retirement context reference')
        clients[index]={key:item for key,item in value.items() if key!='ipv6ContextRef'}
    base=dict(plan);base['context']={k:v for k,v in context.items() if k!='ipv6ContextRef'};base['clients']=clients
    base_size=len(_retirement_json_bounded(base,8<<20))
    field_size=lambda key,container:len(json.dumps(key,ensure_ascii=False).encode())+1+len(shared_raw)+(1 if container else 0)
    expanded=base_size+field_size('ipv6',base['context'])+sum(field_size('ipv6Context',v) for v in clients.values())
    # The original per-artifact and cumulative journal limits remain8/32MiB.
    # Expanded plain JSON has its own finite pre-materialization32MiB bound,
    # under the unchanged1GiB process ceiling. Serialization does not extend
    # the separate original mutation-domain guards in prepare/execute.
    _retirement_need(expanded<=32<<20,'bounded expanded retirement plan bytes before context copies')
    return base,shared,expanded


def retirement_plan_encode(plan):
    """Lossless disk representation; prepare/execute keep their plain API."""
    import hashlib
    _retirement_plan_domain(plan)
    if 'ipv6' not in plan['context']:
        _retirement_need(all('ipv6Context' not in v and 'ipv6ContextRef' not in v for v in plan['clients'].values()),
                         'mixed historical/context retirement artifact')
        _retirement_ref_slots(plan)
        return _retirement_json_bounded(plan,8<<20,sort_keys=False)
    shared=plan['context']['ipv6'];canonical=_retirement_json_bounded(shared,8<<20)[:-1]
    reference=hashlib.sha256(canonical).hexdigest()
    context={k:v for k,v in plan['context'].items() if k!='ipv6'}
    _retirement_need('ipv6ContextRef' not in context,'plain context may not adopt wire reference')
    context['ipv6ContextRef']=reference;clients={}
    for index,value in plan['clients'].items():
        _retirement_need('ipv6ContextRef' not in value and 'ipv6Context' in value
                         and (value['ipv6Context'] is shared or _retirement_equal(value['ipv6Context'],shared)),
                         'all plain retirement clients bind the same full context')
        entry={k:v for k,v in value.items() if k!='ipv6Context'};entry['ipv6ContextRef']=reference
        clients[str(index)]=entry
    packed=dict(plan);packed['context']=context;packed['clients']=clients
    wire=dict(schema=1,format='ready-retirement-context-pool-v1',plan=packed,ipv6Contexts={reference:shared})
    _retirement_wire_parts(wire)
    return _retirement_json_bounded(wire,8<<20)


def retirement_plan_decode(raw):
    """Validate pool and expansion budget before any repeated deep copies."""
    import copy
    _retirement_need(type(raw) is bytes and 0<len(raw)<=8<<20,'bounded retirement artifact bytes')
    def unique(pairs):
        value={}
        for key,item in pairs:
            _retirement_need(key not in value,'duplicate retirement artifact JSON key')
            value[key]=item
        return value
    def invalid_constant(value):raise ValueError('nonfinite retirement artifact JSON number: '+value)
    value=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid_constant)
    if type(value) is dict and value.get('phase')=='ready-retirement-plan':
        _retirement_plan_domain(value);_retirement_ref_slots(value)
        return value
    base,shared,expanded=_retirement_wire_parts(value)
    # Recreate independent raw contexts: an edit to one client cannot silently
    # change another client's provenance or the top-level current context.
    base['context']['ipv6']=copy.deepcopy(shared)
    for client in base['clients'].values():client['ipv6Context']=copy.deepcopy(shared)
    _retirement_plan_domain(base)
    return base


class RetirementJournal:
    """Bounded private before/after and one small durable file per action."""
    def __init__(self, out):
        self.out = pathlib.Path(out); self.used = 0; self.snapshots = {}
        (self.out/'actions').mkdir(mode=0o700)

    def write(self, path, value, cap):
        import os, hashlib
        from rig_runner import save_json
        pooled = path.name in ('plan.json', 'before.json', 'after.json')
        raw = (retirement_plan_encode(value) if pooled else
               (json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n').encode())
        _retirement_need(len(raw) <= cap and self.used+len(raw) <= 32<<20, 'bounded cumulative journal bytes')
        self.used += len(raw)
        save_json(path, json.loads(raw) if pooled else value, compact=True)
        _retirement_need(path.read_bytes() == raw, 'durable journal full-body correspondence')
        return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

    def __call__(self, report):
        for name in ('before', 'after'):
            if name in report and name not in self.snapshots:
                self.snapshots[name] = self.write(self.out/(name+'.json'), report[name], 8<<20)
        active = report.get('activeIndex')
        if active is not None:
            rows = [r for r in report['actions'] if r['index'] == active]
            _retirement_need(len(rows) == 1 and type(active) is int and 1 <= active <= 1000, 'finite current action index')
            self.write(self.out/'actions'/('%04d.json' % active), rows[0], 65536)
        head = dict(schema=1, phase=report['phase'], complete=report['complete'],
                    snapshots=self.snapshots, activeIndex=active, actionCount=len(report.get('actions', [])),
                    retiredCount=len(report.get('retired', [])), recreatedCount=len(report.get('recreated', [])),
                    journalBytes=self.used, guestProductWrites=False, trafficAttempted=False,
                    historicalCreationAuthority=False, scope='ordinary explicit ready-fixture maintenance only')
        if 'error' in report: head['error'] = report['error']
        if report['complete']:
            head.update(retired=report.get('retired', []), recreated=report.get('recreated', []))
        self.write(self.out/'result.json', head, 65536)


def retirement_closing(io, primary, source_close, publish_failure):
    """Retain actual known-handle cleanup and closing evidence on every path."""
    cleanup = dict(attempted=False, outcome=None, ownedChildRemaining=None)
    closing_error = None
    reader = getattr(io, 'reader', None)
    if reader is not None:
        cleanup['attempted'] = True
        try:
            cleanup['outcome'] = reader.cleanup_child()
        except BaseException as error:
            cleanup['error'] = type(error).__name__+': '+str(error)
            closing_error = error
        cleanup['ownedChildRemaining'] = reader.child is not None
    source = dict(attempted=True, equal=None)
    try:
        source_close()
        source['equal'] = True
    except BaseException as error:
        source['error'] = type(error).__name__+': '+str(error)
        if closing_error is None:
            closing_error = error
    payload = dict(schema=1, complete=False, error=type(primary).__name__+': '+str(primary) if primary else None,
        target='bm-scale-s500', ssh='127.0.0.1:2222', trafficAttempted=False,
        mutationState='consult retained action journal; an exception never proves rollback/absence',
        hostCommands=getattr(reader, 'records', None), hostProviders=getattr(reader, 'tools', None),
        boundedGuestCommands=getattr(io, 'report', {}).get('boundedGuestCommands'),
        actualFinalHostCleanup=cleanup, actualSourceClosing=source)
    outcome = cleanup['outcome'] or {}
    uncertain = (not cleanup['attempted'] or cleanup.get('error') is not None
                 or cleanup['ownedChildRemaining'] is True or bool(outcome.get('cleanupError'))
                 or bool(outcome.get('cleanupErrors')) or outcome.get('childCleanupPending') is True)
    if primary is not None:
        if uncertain or source['equal'] is not True:
            primary.add_note('retained closing uncertainty: '+json.dumps(dict(cleanup=cleanup, source=source)))
        try:
            publish_failure(payload)
        except BaseException as secondary:
            primary.add_note('failure evidence publication: '+type(secondary).__name__+': '+str(secondary))
    elif uncertain or source['equal'] is not True:
        if closing_error is None:
            closing_error = ValueError('ready fixture retirement final cleanup/source closing incomplete')
        try:
            publish_failure(payload)
        except BaseException as secondary:
            closing_error.add_note('failure evidence publication: '+type(secondary).__name__+': '+str(secondary))
        raise closing_error
    return dict(cleanup=cleanup, source=source)


def fixture_cpu_argument(value):
    """Keep the historical budget unless the caller explicitly selects 300."""
    import argparse
    if value not in ('75', '300'):
        raise argparse.ArgumentTypeError('fixture CPU seconds must be 75 or 300')
    return int(value)


def fixture_cpu_limit(seconds):
    """Apply the selected per-process limit without raising an inherited hard cap."""
    import resource
    _retirement_need(type(seconds) is int and seconds in (75, 300), 'fixture CPU budget 75 or 300')
    inherited = resource.getrlimit(resource.RLIMIT_CPU)
    _retirement_need(inherited[1] == resource.RLIM_INFINITY or seconds <= inherited[1],
                     'fixture CPU budget exceeds inherited hard limit')
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    applied = resource.getrlimit(resource.RLIMIT_CPU)
    _retirement_need(applied == (seconds, seconds), 'actual fixture CPU budget differs')
    return dict(requestedSeconds=seconds, inherited=list(inherited), applied=list(applied),
                scope='per controller process; not aggregate process-tree CPU')


def main():
    import argparse, os, hashlib, time, resource, signal
    parser = argparse.ArgumentParser(description='Plan or explicitly retire IP-only stale ready scale fixtures; never repair unknown ownership')
    for name in ('profile', 'source-manifest-sha256', 'wire-clients', 'wire-clients-sha256',
                 'backup-report', 'backup-report-sha256', 'out'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--retirement-plan')
    parser.add_argument('--retirement-plan-sha256')
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--execute', action='store_true', help='Explicit pinned plan required; default is read-only census')
    parser.add_argument('--cpu-seconds', type=fixture_cpu_argument, default=75,
                        help='Per-process CPU budget, default 75; explicit 300 also needs a matching enclosing limit')
    args = parser.parse_args()
    _retirement_need(sys_platform() == 'linux' and os.geteuid() == os.getegid() == 0 and args.maintenance,
                     'Linux root and explicit isolated maintenance required')
    _retirement_need(bool(args.retirement_plan) == bool(args.retirement_plan_sha256) == args.execute,
                     'explicit execute/pinned-plan pair; no automatic maintenance')
    for digest in (args.source_manifest_sha256, args.wire_clients_sha256, args.backup_report_sha256):
        _retirement_need(re.fullmatch('[a-f0-9]{64}', digest) is not None, 'SHA256 arguments')
    cpu_policy = fixture_cpu_limit(args.cpu_seconds)
    resource.setrlimit(resource.RLIMIT_AS, (1<<30, 1<<30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); os.umask(0o077)
    memory = pathlib.Path('/proc/meminfo').read_text()
    available = re.search(r'^MemAvailable:\s+([0-9]+) kB$', memory, re.M)
    _retirement_need(available is not None and int(available[1]) >= 2*1024*1024,
                     'original host two-GiB available-memory floor')
    def expired(signum, frame): raise TimeoutError('ready fixture retirement original1800-second operation deadline')
    signal.signal(signal.SIGALRM, expired); signal.alarm(1800); deadline = time.monotonic()+1800
    root = pathlib.Path(__file__).absolute().parent.parent
    manifest_path = root.parent/'source-hashes.json'
    with manifest_path.open('rb') as f: manifest_raw = f.read((8<<20)+1)
    _retirement_need(len(manifest_raw) <= 8<<20 and hashlib.sha256(manifest_raw).hexdigest() == args.source_manifest_sha256,
                     'captured immutable source manifest authority')
    manifest = json.loads(manifest_raw)
    source_opening = _retirement_sources(root, manifest)
    from host_underlay import path_no_links, read_file, decode
    from rig_runner import target_lock, source_hashes, fingerprint, save_json
    from rig_cases import load_profile
    profile = load_profile(args.profile)
    _retirement_need((profile['name'], profile['host'], profile['port'], profile['role']) ==
                     ('bm-scale-s500', '127.0.0.1', 2222, 'scale') and type(profile['port']) is int,
                     'exact isolated scale profile')
    profile_pin = read_file(args.profile, 16384)[1]
    wire_raw, wire_pin = read_file(args.wire_clients, 8<<20)
    backup_raw, backup_pin = read_file(args.backup_report, 8<<20)
    _retirement_need(wire_pin['sha256'] == args.wire_clients_sha256 and backup_pin['sha256'] == args.backup_report_sha256,
                     'actual pinned wire and private backup reports')
    wire, backup = decode(wire_raw), decode(backup_raw)
    _retirement_need(pathlib.Path(backup_pin['path']).is_relative_to(pathlib.Path(profile['rigRoot'])/'recovery'),
                     'private original backup physical root')
    tools = source_hashes()
    def source_guard():
        _retirement_need(manifest_path.read_bytes() == manifest_raw and source_hashes() == tools
                         and read_file(args.profile, 16384)[1] == profile_pin, 'source/profile closing drift')
    out = path_no_links(os.path.abspath(args.out))
    _retirement_need(not out.exists() and not out.is_relative_to(root) and not out.is_relative_to(pathlib.Path(profile['rigRoot'])/'work/transport-clients'),
                     'fresh separate private evidence directory')
    out.mkdir(mode=0o700)
    journal = RetirementJournal(out); io = None; primary = None
    def source_close():
        _retirement_need(time.monotonic() < deadline, 'source closing original operation deadline')
        source_guard()
        _retirement_need(_retirement_sources(root, manifest) == source_opening, 'full source native/body closing')
    try:
        with target_lock(profile) as lease:
            # Retain the owner even when initialization's first command fails.
            io = ReadyRetirementIO.__new__(ReadyRetirementIO)
            ReadyRetirementIO.__init__(io, profile, out, lease, wire, wire_pin, backup, backup_pin, source_guard)
            io.deadline = deadline; io.reader.deadline = deadline
            io.context.update(sourceManifestSha256=args.source_manifest_sha256, profile=profile_pin)
            if args.execute:
                plan_raw, plan_pin = read_file(args.retirement_plan, 8<<20)
                _retirement_need(plan_pin['sha256'] == args.retirement_plan_sha256, 'exact read-only retirement plan pin')
                prepared = retirement_plan_decode(plan_raw)
                report = execute_ready_retirement(io, io.fresh, prepared, journal)
                _retirement_need(read_file(args.retirement_plan, 8<<20)[1] == plan_pin, 'plan closing drift')
            else:
                report = prepare_ready_retirement(io, io.fresh)
                journal.write(out/'plan.json', report, 8<<20)
                save_json(out/'result.json', dict(schema=1, complete=True, phase='ready-retirement-plan',
                    affected=report['identities']['affected'], target=profile['name'], ssh='127.0.0.1:2222',
                    readOnly=True, namespaceMutation=False, trafficAttempted=False, cpuPolicy=cpu_policy), compact=True)
            source_guard()
            _retirement_need(_retirement_sources(root, manifest) == source_opening, 'full source native/body closing')
            io.guard()
            save_json(out/'source-closing.json', dict(complete=True, fullSourceFiles=len(manifest),
                sourceManifestSha256=args.source_manifest_sha256, sourceClosingEqual=True,
                cpuPolicy=cpu_policy, hostCommands=io.reader.records, hostProviders=io.reader.tools, boundedGuestCommands=io.report.get('boundedGuestCommands', [])), compact=True)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            closing = retirement_closing(io, primary, source_close,
                lambda value: journal.write(out/'failure.json', value, 8<<20))
            if primary is None:
                journal.write(out/'final-closing.json', closing, 65536)
        finally:
            signal.alarm(0)
    print(json.dumps(dict(complete=True, phase=report['phase'], target=profile['name'], ssh='127.0.0.1:2222',
                         result=str(out/'result.json'), sensitiveRootsExcludedFromExports=[str(out)],
                         forwardingAccepted=False)))


def sys_platform():
    import sys
    return sys.platform


if __name__ == '__main__':
    main()

