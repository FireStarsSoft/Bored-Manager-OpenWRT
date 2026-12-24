"""Exact UCI additions for the private topology plans; no live mutations."""
from load_topology import topology


def verify_notices(stderr, result, plan):
    expected=['bm-agent: notice pool rig500: removed 500 interface(s)']+[
        f'bm-agent: notice pool {p["id"]}: {len(p["members"])} interface(s) added, 0 removed, 0 rewritten' for p in plan['pools']]
    if result.get('logs')!=expected or stderr.decode().splitlines()!=expected:
        raise ValueError('unexpected runtime diagnostic or missing product notice')


def section(kind, name, **options):
    return dict(type=kind, name=name, options={k:str(v) if not isinstance(v,list) else v for k,v in options.items()})


def recipe(plan):
    if plan != topology(plan.get('variant')):raise ValueError('exact private topology plan required')
    network=[]; binder=[]; dhcp=[]; dns=[]; static_index=0
    tables={wan['name']:wan['table'] for wan in plan['ordinaryWans']}
    for group,pool in enumerate(plan['pools'],1):
        network.append(section('device',f'rig_carrier{group}',name_=pool['carrier'],type_='8021q',ifname='eth2',vid=100+group,ipv6=0))
    for group,lan in enumerate(plan['lans'],1):
        network += [section('device',f'rig_lan_device{group}',name_=lan['device'],type_='8021q',ifname='br-lan',vid=lan['vlan'],ipv6=0),
            section('interface',lan['name'],proto='static',device=lan['device'],ipaddr=lan['gateway'],netmask='255.255.252.0',ipv6=0)]
        if lan['dhcpClients']:
            binder.append(section('instance',lan['instance'],lan=lan['name'],carrier=lan['carrier'],enabled=1,sticky=1,remap=1,
                clients_per_wan=lan['clientsPerWan'],rule_pref_base=20000+(group-1)*11000,catch_all_pref=30000+(group-1)*11000,catch_all_table=250+group))
            dns_name=f'rig_dns{group}'
            dns.append(section('dnsmasq',dns_name,interface=[lan['name']]+(['loopback'] if group==1 else []),
                notinterface=[] if group==1 else ['loopback'],leasefile=lan['leaseFile'],localuse=1 if group==1 else 0,nonwildcard=1))
            dhcp.append(section('dhcp',lan['name'],interface=lan['name'],instance=dns_name,start=100,limit=lan['dhcpClients'],
                leasetime='12h',ignore=0,dhcpv6='disabled',ra='disabled'))
        else:
            dhcp.append(section('dhcp',lan['name'],interface=lan['name'],ignore=1))
        for client in lan['clients']:
            if client['method']=='static':
                binder.append(section('direct',f'rig_static{client["index"]:04d}',enabled=1,ip=client['address'],wan=client['directWan'],
                    lan=lan['name'],when_down='hold',pref=19000+static_index,table=tables[client['directWan']]))
                static_index+=1
    for wan in plan['ordinaryWans']:
        network += [section('device','rig_dev_'+wan['name'],name_=wan['device'],type_='8021q',ifname='eth2',vid=wan['device'].split('.')[-1],ipv6=0),
            section('interface',wan['name'],proto='static',device=wan['device'],ipaddr=wan['address'],netmask='255.255.255.252',
                gateway=wan['gateway'],ip4table=wan['table'],metric=wan['table'],ipv6=0,peerdns=0,defaultroute=1)]
    # UCI option names overlap the section's own identity fields in Python.
    for row in network:
        for old,new in [('name_','name'),('type_','type')]:
            if old in row['options']:row['options'][new]=row['options'].pop(old)
    return dict(schema=1,variant=plan['variant'],network=network,binder=binder,dhcp=dhcp,dns=dns,
        lanNetworks=[lan['name'] for lan in plan['lans']],wanNetworks=plan['wanNames'],
        ordinaryNetworks=[wan['name'] for wan in plan['ordinaryWans']],pools=plan['pools'],expected=plan['expected'])
