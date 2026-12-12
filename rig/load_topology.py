"""Deterministic identities for the isolated 500-WAN/1,000-IP workloads.

This declares clients, not merely subnet sizes. VLAN-backed carriers share
the private test wire; they do not represent additional physical NICs.
"""
import ipaddress
import json
import pathlib

STAGED_LOADS = {'single-50': (50, 100), 'single-250': (250, 500)}
VARIANTS = ('multi', 'mixed', 'over-support', *STAGED_LOADS)


def load_plan(file):
    value = json.loads(pathlib.Path(file).read_text())
    if not isinstance(value, dict) or value.get('variant') not in VARIANTS or value != topology(value['variant']):
        raise ValueError('plan differs from the declared isolated topology')
    return value


def pool(group, count):
    return dict(id=f'rig_multi{group}', prefix=f'rm{group}', mode='multi',
        carrier=f'eth2.{100+group}', carrier_mode='direct', mac_mode='inherit',
        username='rig', password='rigpass', table_base=10000+(group-1)*5000,
        zone='bmwanpool', members=[{'vlan': i} for i in range(1, count+1)])


def topology(variant):
    if variant not in VARIANTS: raise ValueError('unknown topology')
    mixed = variant == 'mixed'; boundary = variant == 'over-support'
    staged = STAGED_LOADS.get(variant)
    pools = ([pool(1, staged[0])] if staged else
             [pool(1, 400 if mixed else 250), pool(2, 80 if mixed else 251 if boundary else 250)])
    lans = []
    index = 0
    counts = ([(staged[1], 0)] if staged else
              [(600,0),(200,0),(0,200)] if mixed else [(500,0),(501 if boundary else 500,0)])
    for group,(dhcp,static) in enumerate(counts,1):
        subnet = ipaddress.ip_network(f'10.{30+group}.0.0/22')
        clients = []
        for slot in range(dhcp+static):
            index += 1
            clients.append(dict(index=index, mac=f'02:42:39:00:{index//256:02x}:{index%256:02x}',
                address=str(subnet.network_address+100+slot), method='dhcp' if slot<dhcp else 'static',
                hostname=f'bmr-wire{index:04d}', directWan=f'rn{slot%20+1:04d}' if static else None))
        lans.append(dict(name=f'rig_lan{group}', device=f'br-lan.{30+group}',
            gateway=str(subnet.network_address+1), prefix=22, vlan=30+group, bridge=f'bmr-tlan{group}',
            hostVlan=f'bmr-lan.{30+group}', leaseFile=f'/tmp/rig-lan{group}.leases',
            clients=clients, dhcpClients=dhcp, staticClients=static,
            instance=f'rig_multi{group}' if dhcp else None,
            carrier=f'eth2.{100+group}' if dhcp else None,
            clientsPerWan=3 if mixed and group==2 else 2))
    ordinary = [dict(name=f'rn{i:04d}', device=f'eth2.{1800+i}', hostDevice=f'bmr-wan.{1800+i}',
        address=f'10.90.{i}.2', gateway=f'10.90.{i}.1', prefix=30, table=24000+i) for i in range(1,21)] if mixed else []
    wan_names = [p['prefix']+str(m['vlan']) for p in pools for m in p['members']] + [w['name'] for w in ordinary]
    value = dict(schema=1, variant=variant, target='bm-scale-s500', ssh='127.0.0.1:2222',
        pools=pools, lans=lans, ordinaryWans=ordinary, expected=dict(wan=len(wan_names), lan=index,
            pppoe=sum(len(p['members']) for p in pools), ordinary=len(ordinary),
            dhcp=sum(lan['dhcpClients'] for lan in lans), static=sum(lan['staticClients'] for lan in lans)),
        wanNames=wan_names, supported=dict(wan=500,lan=1000), expectedWarning=boundary,
        physicalWanWires=1, logicalPppCarriers=len(pools),
        scope='private VLAN-backed logical carriers; no ISP sessions or extra physical NIC claim')
    if staged:
        value['restorationReference'] = dict(wan=500, lan=1000)
        value['stagedWorkload'] = 'single-pool intermediate load; not full target acceptance'
    validate(value)
    return value


def validate(value):
    """Reject identity collisions and invalid/orphaned client forwarding plans."""
    if value.get('target')!='bm-scale-s500' or value.get('ssh')!='127.0.0.1:2222': raise ValueError('isolated scale target required')
    pools, lans, ordinary = value['pools'], value['lans'], value['ordinaryWans']
    names = [p['prefix']+str(m['vlan']) for p in pools for m in p['members']] + [w['name'] for w in ordinary]
    if names!=value['wanNames'] or len(names)!=len(set(names)) or len(names)!=value['expected']['wan']:
        raise ValueError('missing or duplicate logical WAN')
    tables = [p['table_base']+m['vlan'] for p in pools for m in p['members']] + [w['table'] for w in ordinary]
    if len(tables)!=len(set(tables)): raise ValueError('routing table overlap')
    clients = [c for lan in lans for c in lan['clients']]
    if len(clients)!=value['expected']['lan']: raise ValueError('missing client identities')
    for key in ['index','mac','address','hostname']:
        if len({c[key] for c in clients})!=len(clients): raise ValueError('duplicate client '+key)
    networks=[]
    for lan in lans:
        network=ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix'])).network
        if any(network.overlaps(other) for other in networks): raise ValueError('LAN subnets overlap')
        networks.append(network)
        for c in lan['clients']:
            ip=ipaddress.ip_address(c['address'])
            if ip not in network or str(ip)==lan['gateway'] or ip in [network.network_address, network.broadcast_address]:
                raise ValueError('client outside usable LAN')
            if c['method']=='static' and c['directWan'] not in {w['name'] for w in ordinary}:
                raise ValueError('static client has no declared direct WAN')
            if c['method'] not in ['dhcp','static']: raise ValueError('unknown client method')
        if lan['dhcpClients']:
            seats=sum(len(p['members']) for p in pools if p['carrier']==lan['carrier'])*lan['clientsPerWan']
            if seats<lan['dhcpClients']: raise ValueError('insufficient declared binding seats')
        if sum(c['method']=='dhcp' for c in lan['clients'])!=lan['dhcpClients'] or sum(c['method']=='static' for c in lan['clients'])!=lan['staticClients']:
            raise ValueError('client method totals differ')
    if value['expectedWarning'] != (len(names)>500 or len(clients)>1000): raise ValueError('support warning prediction differs')
    return value
