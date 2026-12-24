"""Explicit small upgrade-VM data plane; no network operations at import.

This is an environment description and evidence adapter for existing rig
tools. It never turns a profile's port, an empty reply, or a legacy reply into
modern scale readiness. The default scale and idle upgrade environments are
unchanged.
"""
import copy
import hashlib
import ipaddress
import json
import pathlib
import re

KIND = 'upgrade241-small-v1'
NAME = 'bm-upgrade-acceptance'
LAN = '10.241.0.1/24'
PEER = '10.241.64.1'
PEER_POOL = '10.241.64.2/29'
PEER_CLI_PORT = 2431
VLANS = (101, 102)
POOL = 'rig241'
INSTANCE = 'rig241_clients'
LEGACY_SOURCE_PINS = {
    'bm/pppoe/service.uc': '5af577410795f9034c628ff3023a6aa35e333d625ad857604fa09d028f2981bc',
    'bm/pppoe/sessions.uc': '1fb7c09edbd1e2bf2e76779504a4ef70c1ab8d152cd72c308024329fc7dbdde1',
    'bm/wanbind/service.uc': '54135a91d9bde701738df39be875d7d7391eaef148705745e92ca3f4a923be69',
    'bm/pppoe/config.uc': '6d5d9916e6607f5c25a92019c9f2dff4a1303d3033ba80e6f927b97c4eb44508',
    'bm/pppoe/sections.uc': '4ea7f4cff469056835c71187c7da1411ef8f1b36e5450e941dbe01fc6c604a79',
    'bm/pppoe/firewall.uc': 'b51a12e10f31cafd498fa3e3ea6946ccbe212a5de94fce561f69814dd4ba6ed4',
    'bm/wanbind/prepare.uc': '16274a9eecbb398be24b941c89067d37f1e4ae7bb3a3abc6b70e7d76bc02d798',
}


def require(ok, why):
    if not ok:
        raise ValueError('upgrade241 fixture: ' + why)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
                       ensure_ascii=False, allow_nan=False) + '\n').encode()


def environment(profile):
    """Exactly one named environment, never a generic endpoint override."""
    require(type(profile) is dict and
            (profile.get('role'), profile.get('name'), profile.get('host'), profile.get('port')) ==
            ('upgrade', NAME, '127.0.0.1', 2223) and type(profile['port']) is int,
            'exact isolated upgrade target')
    root = profile.get('rigRoot')
    require(type(root) is str and re.fullmatch(r'/[A-Za-z0-9_./-]+', root) and
            pathlib.PurePosixPath(root).name == NAME and
            '..' not in pathlib.PurePosixPath(root).parts and
            str(pathlib.PurePosixPath(root)) == root, 'dedicated canonical upgrade root')
    require(profile.get('dataPlane') == KIND, 'explicit upgrade-only dataPlane profile')
    return dict(schema=1, kind=KIND, role='upgrade', name=NAME, host='127.0.0.1', port=2223,
                rigRoot=root, work=root + '/work/upgrade241',
                image=root + '/work/openwrt.img', console=root + '/work/console.sock',
                bridges={'lan': 'bmr241-lan', 'wan': 'bmr241-wan'},
                bridgeMacs={'lan':'02:42:24:00:00:01','wan':'02:42:24:00:00:02'},
                taps={'lan': 'bmr241-tap0', 'wan': 'bmr241-tap1'},
                guestDevices={'management': 'eth0', 'lan': 'eth1', 'wan': 'eth2'},
                macs={'lan': '52:54:00:42:24:01', 'wan': '52:54:00:42:24:02'},
                lan=LAN, lanInterface='rig241_lan', peerAddress=PEER, peerPool=PEER_POOL,
                peerCliPort=PEER_CLI_PORT, vlans=list(VLANS), pool=POOL, instance=INSTANCE,
                wanCount=2, clientCount=2, window=1)


def validate_environment(value):
    require(type(value) is dict, 'typed environment')
    profile = {k: value.get(k) for k in ('role', 'name', 'host', 'port', 'rigRoot')}
    profile['dataPlane'] = value.get('kind')
    expected = environment(profile)
    require(canonical(value) == canonical(expected), 'complete fixed environment identity')
    return copy.deepcopy(expected)


def environment_sha(value):
    return hashlib.sha256(canonical(validate_environment(value))).hexdigest()


def qemu_argv(original, value):
    """Append dedicated NICs while preserving the exact management VM argv."""
    value = validate_environment(value)
    from lab_resume import upgrade_argv
    require(original == upgrade_argv(value['rigRoot']), 'exact existing original upgrade launcher')
    require(type(original) is list and all(type(v) is str for v in original), 'original QEMU argv')
    require(original.count('-name') == 1 and original[original.index('-name') + 1] == NAME and
            original.count('-drive') == 1 and
            original.count('-netdev') == original.count('-device') == 1,
            'unchanged management-only upgrade argv')
    require('hostfwd=tcp:127.0.0.1:2223-:22' in original[original.index('-netdev') + 1] and
            'netdev=management' in original[original.index('-device') + 1],
            'existing management endpoint and NIC')
    extra = []
    for side in ('lan', 'wan'):
        netid = 'upgrade241-' + side
        extra += ['-netdev', 'tap,id=' + netid + ',ifname=' + value['taps'][side] +
                  ',script=no,downscript=no', '-device', 'virtio-net-pci,netdev=' + netid +
                  ',mac=' + value['macs'][side]]
    return list(original) + extra


def client_identity(row, lan, value):
    value = validate_environment(value)
    require(str(lan) == value['lan'] and type(row) is dict, 'declared functional LAN')
    mac = row.get('mac', '')
    require(mac in ('02:42:39:00:00:01', '02:42:39:00:00:02'), 'one of the two declared DHCP clients')
    index = int(mac[-2:], 16)
    address = ipaddress.IPv4Address(row.get('ip', ''))
    require(address in lan.network and address not in
            (lan.ip, lan.network.network_address, lan.network.broadcast_address), 'actual leased address')
    return dict(schema=3, environment=KIND, index=index, namespace='bmr241c%04d' % index,
                veth='bmr241v%04d' % index, bridge='bmr241l1', uplink='bmr241u1',
                downlink='bmr241d1', rootBridge=value['bridges']['lan'], mac=mac,
                ip=str(address), prefix=lan.network.prefixlen, gateway=str(lan.ip))


def pool_spec(factory, value):
    """Project the qualified modern generator into the exact legacy RPC shape.

    Both callers are the genuine241 fixture or its declaration projection.
    The general load generator still carries its modern guard option; 2.4.1
    rejects that undeclared named argument before its handler runs.
    """
    validate_environment(value)
    spec = factory(2, 101)
    require(type(spec) is dict and set(spec) == {
        'id','mode','prefix','carrier','username','password','table_base','zone','guard','members'},
        'qualified modern two-member generator shape')
    require(all(type(spec[k]) is str for k in
        ('id','mode','prefix','carrier','username','password','zone','guard')) and
        spec['id']=='rig500' and spec['mode']=='multi' and spec['prefix']=='r5' and
        spec['guard']=='off' and type(spec['table_base']) is int,
        'qualified modern generator types/defaults; no unknown guard projection')
    require(spec.get('carrier') == 'eth2' and spec.get('table_base') == 10000 and
            spec.get('members') == [{'vlan': 101}, {'vlan': 102}], 'original two-member pool generator')
    legacy = {key: item for key, item in spec.items() if key != 'guard'}
    return dict(legacy, id=POOL, prefix='r241',zone='rig241wan',lan_forward=False)


def instance_spec(value):
    validate_environment(value)
    return dict(id=INSTANCE, lan='rig241_lan', carrier='eth2', enabled=True,
                clients_per_wan=1, sticky=True, remap=False, rule_pref_base=20000,
                catch_all_pref=30000, catch_all_table=253,wan_warn_uptime=5,wan_error_grace=20,release_grace=120)


def topology_plan(value):
    value=validate_environment(value)
    return dict(schema=1,environment=KIND,lans=[dict(name=value['lanInterface'],
        bridge=value['bridges']['lan'],device='eth1',gateway='10.241.0.1',prefix=24,
        leaseFile='/tmp/dhcp.leases',dhcpClients=2,clients=[dict(index=i,method='dhcp',
            hostname='bmr241-wire%04d'%i,mac='02:42:39:00:00:%02x'%i) for i in (1,2)])])


def selected_clients(rows,value):
    value=validate_environment(value)
    require(type(rows) is list and len(rows)==2 and
        {r.get('mac') for r in rows}=={'02:42:39:00:00:01','02:42:39:00:00:02'} and
        len({r.get('ip') for r in rows})==2,'both current verified DHCP clients')
    lan=ipaddress.ip_interface(value['lan'])
    return [dict(client_identity(row,lan,value),lan=value['lanInterface']) for row in rows]


def host_link_plan(value):
    value=validate_environment(value)
    result=[]
    for side in ('lan','wan'):
        bridge=value['bridges'][side];tap=value['taps'][side]
        result += [dict(name=bridge,create=['ip','link','add',bridge,'type','bridge'],
                        setup=[['ip','link','set',bridge,'address',value['bridgeMacs'][side]],['ip','link','set',bridge,'up']]),
                   dict(name=tap,create=['ip','tuntap','add','dev',tap,'mode','tap','user','root'],
                        setup=[['ip','link','set',tap,'master',bridge],['ip','link','set',tap,'up']])]
    for vlan in value['vlans']:
        bridge=value['bridges']['wan'];name=bridge+'.'+str(vlan)
        result.append(dict(name=name,create=['ip','link','add','link',bridge,'name',name,
                    'type','vlan','id',str(vlan)],setup=[['ip','link','set',name,'up']]))
    return result


def host_prefixes_free(addresses,routes,value):
    """Require the two fixed IPv4 fixture networks to be unused before start."""
    value=validate_environment(value)
    protected=(ipaddress.ip_interface(value['lan']).network,
               ipaddress.ip_network(value['peerPool'],strict=False))
    require(type(addresses) is list and type(routes) is list,'complete host IPv4 address/route inventories')
    seen=set()
    for link in addresses:
        require(type(link) is dict and type(link.get('ifname')) is str and
            link['ifname'] not in seen and type(link.get('addr_info')) is list,'complete unique host address rows')
        seen.add(link['ifname'])
        for row in link['addr_info']:
            require(type(row) is dict and row.get('family')=='inet' and
                type(row.get('prefixlen')) is int,'typed IPv4 host address')
            subnet=ipaddress.ip_interface(str(row.get('local'))+'/'+str(row['prefixlen'])).network
            require(subnet.version==4 and not any(subnet.overlaps(p) for p in protected),
                    'existing host address overlaps the dedicated upgrade fixture')
    for row in routes:
        require(type(row) is dict and type(row.get('dst')) is str,'complete host route destination')
        if row['dst']!='default':
            subnet=ipaddress.ip_network(row['dst'],strict=False)
            require(subnet.version==4 and not any(subnet.overlaps(p) for p in protected),
                    'existing host route overlaps the dedicated upgrade fixture')
        for key in ('gateway','prefsrc'):
            if key in row:
                address=ipaddress.ip_address(row[key])
                require(address.version==4 and not any(address in p for p in protected),
                        'existing host gateway/source uses the dedicated fixture prefix')
    return True


def peer_config(template,value):
    """Render the existing peer template with fixed, disjoint fixture data."""
    value=validate_environment(value)
    require(type(template) is str and all(template.count(needle)==1 for needle in
        ('interface=re:^@WAN@\\.[0-9]+$','gw-ip-address=10.64.0.1','10.64.0.2/19',
         'tcp=127.0.0.1:2001')),'exact existing peer template configuration seams')
    text=template.replace('interface=re:^@WAN@\\.[0-9]+$',
        '\n'.join('interface='+value['bridges']['wan']+'.'+str(v) for v in value['vlans']))
    text=text.replace('gw-ip-address=10.64.0.1','gw-ip-address='+value['peerAddress'])
    # The peer's CIDR parser includes .7; keep allocation within the declared
    # /29 host domain required by legacy_sessions(), excluding gateway .1.
    text=text.replace('10.64.0.2/19','10.241.64.2-6')
    text=text.replace('tcp=127.0.0.1:2001','tcp=127.0.0.1:'+str(value['peerCliPort']))
    for key,replacement in (('@WORK@',value['work']),('@ACCEL@',value['work']+'/accel-ppp/build/accel-pppd'),
                             ('@CHAP@',value['work']+'/chap-secrets')):
        text=text.replace(key,replacement)
    require('@' not in text.replace('`eth1`',''),'all template data resolved')
    return text


def legacy_identity(agent, ppp, binding):
    for body, name, api in ((agent, 'bm-agent', 3), (ppp, 'bm-pppoe-pool', 4),
                            (binding, 'bm-wanbind', 2)):
        require(type(body) is dict and body.get('name') == name and body.get('release') == '2.4.1'
                and type(body.get('apiVersion')) is int and body['apiVersion'] == api,
                'actual genuine2.4.1 component identity')
    require(type(agent.get('schema')) is int and type(agent.get('dataSchema')) is int and
            agent['schema'] == agent['dataSchema'] == 3 and
            agent.get('guard') == {'armed': False} and agent['guard']['armed'] is False and
            not set(agent) & {'backend', 'native', 'contractRev'}, 'legacy schema/guard; absent modern fields stay unknown')


def legacy_source_authority(build,observed):
    """Join the selected installed source bodies to the original full APK proof."""
    require(type(build) is dict and type(build.get('payload')) is dict and type(observed) is list,
            'complete installed legacy payload correspondence')
    by={r['path']:r for r in observed}
    require(len(by)==len(observed),'unique installed payload rows')
    joined={}
    for relative,digest in LEGACY_SOURCE_PINS.items():
        path='usr/share/ucode/'+relative
        expected=build['payload'].get(path);actual=by.get(path)
        require(type(expected) is dict and type(actual) is dict and
            expected.get('sha256')==actual.get('sha256')==digest and
            type(expected.get('size')) is int and type(expected.get('mode')) is int and
            actual.get('identity',{}).get('type')=='file' and
            all(type(actual['identity'].get(k)) is int and actual['identity'][k]==v for k,v in
                (('uid',0),('gid',0),('nlink',1),('size',expected['size']),('mode',expected['mode']))),
            'exact genuine source constructor/API body '+path)
        joined[path]=copy.deepcopy(actual)
    return joined


def empty_owned_configuration(sections):
    """The legacy reconciler must not adopt an existing pool/forwarding."""
    require(type(sections) is dict and set(sections)=={'network','dhcp','firewall','bm_pppoe','bm_wanbind'},
            'complete pre-write functional config view')
    for row in sections['bm_pppoe'].values():
        require(row.get('.type') not in ('pool','member'),'existing configured pool/member is outside the empty fixture')
    for row in sections['bm_wanbind'].values():
        require(row.get('.type')!='instance','existing configured binding is outside the empty fixture')
    require(not any(name=='bmfwd' or name.startswith('bmfwd_') for name in sections['firewall']),
            'legacy global forwarding reconciler may not adopt prior forwarding')
    return True


def legacy_sessions(reply, stats, value):
    """Read the retained legacy page schema, not fabricated modern flags."""
    validate_environment(value)
    require(type(reply) is dict and set(reply) == {'sessions', 'limit', 'offset', 'total', 'truncated', 'blind'},
            'exact legacy session page')
    require(type(reply['total']) is int and reply['total'] == 2 and
            type(reply['offset']) is int and reply['offset'] == 0 and
            type(reply['limit']) is int and reply['limit'] == 500 and
            reply['truncated'] is False and reply['blind'] is None and
            type(reply['sessions']) is list and len(reply['sessions']) == 2,
            'complete untruncated nonblind two-WAN legacy page')
    require(type(stats) is dict and type(stats.get('sessions')) is int and stats['sessions'] == 2 and
            type(stats.get('queueDepth')) is int and stats['queueDepth'] == 0,
            'actual legacy two sessions with no queued dial')
    rows = reply['sessions']
    require({r.get('section') for r in rows} == {'r241101', 'r241102'}, 'both exact owned WAN sections')
    addresses = set()
    for row in rows:
        vlan = int(row['section'][4:])
        require(row.get('pool') == POOL and row.get('device') == 'eth2.%d' % vlan and
                type(row.get('vlan')) is int and row['vlan'] == vlan and
                type(row.get('table')) is int and row['table'] == 10000 + vlan and
                row.get('status') == 'up' and row.get('autostart') is True and
                re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', row.get('mac', '')),
                'owned connected VLAN/PPP/table identity')
        address = ipaddress.IPv4Address(row.get('ip', ''))
        pool = ipaddress.IPv4Network(PEER_POOL, strict=False)
        require(address in pool and address not in (pool.network_address, pool.broadcast_address)
                and str(address) != PEER and address not in addresses, 'distinct declared peer-pool address')
        addresses.add(address)
    return copy.deepcopy(rows)


def legacy_assignments(reply, info, sessions, clients, value):
    """Verify unpaginated legacy assignments against independent current WANs.

    Return selected oracle tuples separately; retain the raw reply unchanged.
    No read/complete/capped/wanStatus field is invented in a legacy response.
    """
    validate_environment(value)
    require(type(reply) is dict and set(reply) == {'assignments'} and
            type(reply['assignments']) is list and len(reply['assignments']) == 2,
            'complete explicit two-client legacy assignment reply')
    require(type(info) is dict and info.get('name') == 'bm-wanbind' and info.get('release') == '2.4.1'
            and type(info.get('apiVersion')) is int and info['apiVersion'] == 2 and
            info.get('netifd', {}).get('ok') is True and
            type(info.get('netlink', {}).get('unverified')) is int and info['netlink']['unverified'] == 0,
            'legacy publisher identity and kernel write verification')
    core = info.get('core', {})
    # Legacy info.core describes config-direct bindings, independently of the
    # instance engine below. This fixture declares only rig241_clients.
    require(type(core) is dict and core.get('ready') is True and
            type(core.get('bindings')) is int and core['bindings'] == 0 and
            type(core.get('bound')) is int and core['bound'] == 0 and
            all(type(core.get(k)) is int and core[k] == 0 for k in
                ('held', 'fallback', 'stranded', 'shadowed', 'waiting', 'disabled', 'refused', 'unverified')),
            'instance-only fixture has no direct legacy bindings or unknown direct state')
    instances=info.get('instances');configured=info.get('configured')
    require(type(instances) is list and len(instances)==1 and type(configured) is list and len(configured)==1,
            'exact one owned instance and configured scope')
    instance=instances[0];config=configured[0]
    require(instance.get('id')==config.get('id')==INSTANCE and instance.get('ready') is True and
        instance.get('enabled') is True and instance.get('sticky') is True and instance.get('remap') is False and
        instance.get('lan')=='rig241_lan' and instance.get('carrier')=='eth2' and
        all(type(instance.get(k)) is int and instance[k]==v for k,v in
            (('bound',2),('clientsPerWan',1),('carrying',2),('waiting',0),('held',0),('devices',2))),
        'source-grounded complete two-client legacy instance')
    require(type(clients) is list and len(clients) == 2 and
            len({r['mac'] for r in clients}) == len({r['ip'] for r in clients}) == 2,
            'two distinct current verified DHCP identities')
    leased = {r['mac']: r['ip'] for r in clients}
    wans = {r['section']: r for r in sessions}
    require(len(wans) == 2, 'two independently verified current WANs')
    selected, seen, prefs, occupied = [], set(), set(), set()
    for row in reply['assignments']:
        require(type(row) is dict and row.get('instance') == INSTANCE and
                row.get('mac') in leased and row.get('ip') == leased[row['mac']],
                'exact actual MAC/IP/instance assignment')
        wan = wans.get(row.get('wan'))
        require(wan is not None and row['mac'] not in seen and row['wan'] not in occupied and
                type(row.get('table')) is int and row['table'] == wan['table'] and
                type(row.get('pref')) is int and 20000 <= row['pref'] < 30000 and
                row['pref'] not in prefs, 'distinct client-to-WAN/table/rule mapping')
        seen.add(row['mac']); prefs.add(row['pref']); occupied.add(row['wan'])
        selected.append(dict(ip=row['ip'], mac=row['mac'], wan=row['wan'], table=row['table'],
                             pref=row['pref'], wanIp=wan['ip'], source='verified-legacy-assignment-and-session'))
    return selected


def stable_sessions(before,after):
    """Compare immutable actual identities, retaining changing telemetry raw."""
    fields=('section','pool','device','vlan','table','status','autostart','mac','ip')
    left={r['section']:r for r in before};right={r['section']:r for r in after}
    require(set(left)==set(right),'same WAN membership')
    for name,row in left.items():
        require(canonical({k:row[k] for k in fields})==canonical({k:right[name][k] for k in fields}),
                'same WAN identity/native routing scope')
        for side in (row,right[name]):
            for key in ('uptime','rxBps','txBps'):
                require(type(side.get(key)) in (int,float) and side[key]>=0 and
                        __import__('math').isfinite(side[key]),'actual bounded legacy telemetry')
        require(right[name]['uptime']>=row['uptime'],'WAN uptime must not reset during forwarding')
    return True
