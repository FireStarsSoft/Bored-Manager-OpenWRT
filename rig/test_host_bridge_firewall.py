"""Fixed host bridge/firewall contracts; no live inventory, VM or host writes."""
import copy
import contextlib
import tempfile
import importlib.util
import pathlib
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('host_bridge_firewall', pathlib.Path(__file__).with_name('host-bridge-firewall.py'))
h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
C = 'bm-rig-bridge-'+'a'*32


NATIVE_FIXTURE = '{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"ip","name":"filter","handle":1}},{"chain":{"family":"ip","table":"filter","name":"WSLOUTPUT","handle":1,"type":"filter","hook":"output","prio":0,"policy":"accept"}},{"chain":{"family":"ip","table":"filter","name":"DOCKER","handle":3}},{"chain":{"family":"ip","table":"filter","name":"DOCKER-FORWARD","handle":4}},{"chain":{"family":"ip","table":"filter","name":"DOCKER-INTERNAL","handle":7}},{"chain":{"family":"ip","table":"filter","name":"FORWARD","handle":8,"type":"filter","hook":"forward","prio":0,"policy":"drop"}},{"chain":{"family":"ip","table":"filter","name":"DOCKER-USER","handle":17}},{"chain":{"family":"ip","table":"filter","name":"DOCKER-BRIDGE","handle":23}},{"chain":{"family":"ip","table":"filter","name":"DOCKER-CT","handle":24}},{"chain":{"family":"ip","table":"filter","name":"DOCKER-ISOLATION-STAGE-1","handle":25}},{"chain":{"family":"ip","table":"filter","name":"DOCKER-ISOLATION-STAGE-2","handle":26}},{"rule":{"family":"ip","table":"filter","chain":"WSLOUTPUT","handle":2,"expr":[{"counter":{"packets":0,"bytes":0}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER","handle":50,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.5"}},{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"br-fixture0"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER","handle":32,"expr":[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER","handle":45,"expr":[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"docker0"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"docker0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-FORWARD","handle":30,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-CT"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-FORWARD","handle":29,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-ISOLATION-STAGE-1"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-FORWARD","handle":28,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-BRIDGE"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-FORWARD","handle":31,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-FORWARD","handle":44,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"docker0"}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}},{"rule":{"family":"ip","table":"filter","chain":"FORWARD","handle":43,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-USER"}}]}},{"rule":{"family":"ip","table":"filter","chain":"FORWARD","handle":27,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-FORWARD"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-BRIDGE","handle":34,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-BRIDGE","handle":47,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"docker0"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-CT","handle":33,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"br-fixture0"}},{"xt":{"type":"match","name":"conntrack"}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-CT","handle":46,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"docker0"}},{"xt":{"type":"match","name":"conntrack"}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-ISOLATION-STAGE-1","handle":35,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-ISOLATION-STAGE-2"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-ISOLATION-STAGE-1","handle":48,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"docker0"}},{"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"docker0"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-ISOLATION-STAGE-2"}}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-ISOLATION-STAGE-2","handle":49,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"docker0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}},{"rule":{"family":"ip","table":"filter","chain":"DOCKER-ISOLATION-STAGE-2","handle":36,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}},{"table":{"family":"ip","name":"nat","handle":2}},{"chain":{"family":"ip","table":"nat","name":"WSLPOSTROUTING","handle":1,"type":"nat","hook":"postrouting","prio":99,"policy":"accept"}},{"chain":{"family":"ip","table":"nat","name":"PREROUTING","handle":9,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"chain":{"family":"ip","table":"nat","name":"OUTPUT","handle":11,"type":"nat","hook":"output","prio":-100,"policy":"accept"}},{"chain":{"family":"ip","table":"nat","name":"POSTROUTING","handle":14,"type":"nat","hook":"postrouting","prio":100,"policy":"accept"}},{"chain":{"family":"ip","table":"nat","name":"DOCKER","handle":17}},{"rule":{"family":"ip","table":"nat","chain":"WSLPOSTROUTING","handle":2,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink0"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"WSLPOSTROUTING","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink0"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"WSLPOSTROUTING","handle":4,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink1"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"WSLPOSTROUTING","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink1"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"WSLPOSTROUTING","handle":6,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink2"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"WSLPOSTROUTING","handle":7,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink2"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","handle":18,"expr":[{"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER"}}]}},{"rule":{"family":"ip","table":"nat","chain":"OUTPUT","handle":19,"expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"192.0.2.1","len":8}}}},{"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER"}}]}},{"rule":{"family":"ip","table":"nat","chain":"POSTROUTING","handle":24,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"192.0.2.2","len":16}}}},{"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"docker0"}},{"counter":{"packets":0,"bytes":0}},{"xt":{"type":"target","name":"MASQUERADE"}}]}},{"rule":{"family":"ip","table":"nat","chain":"POSTROUTING","handle":21,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"192.0.2.3","len":16}}}},{"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"xt":{"type":"target","name":"MASQUERADE"}}]}},{"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":25,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"docker0"}},{"counter":{"packets":0,"bytes":0}},{"return":null}]}},{"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":22,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"return":null}]}},{"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":20,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"192.0.2.1","len":8}}}},{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"loopback0"}},{"counter":{"packets":0,"bytes":0}},{"return":null}]}},{"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":26,"expr":[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"counter":{"packets":0,"bytes":0}},{"xt":{"type":"target","name":"DNAT"}}]}},{"table":{"family":"ip6","name":"filter","handle":3}},{"chain":{"family":"ip6","table":"filter","name":"WSLOUTPUT","handle":1,"type":"filter","hook":"output","prio":0,"policy":"accept"}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER-FORWARD","handle":4}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER-INTERNAL","handle":7}},{"chain":{"family":"ip6","table":"filter","name":"FORWARD","handle":8,"type":"filter","hook":"forward","prio":0,"policy":"accept"}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER-USER","handle":13}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER","handle":15}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER-BRIDGE","handle":16}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER-CT","handle":17}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER-ISOLATION-STAGE-1","handle":18}},{"chain":{"family":"ip6","table":"filter","name":"DOCKER-ISOLATION-STAGE-2","handle":19}},{"rule":{"family":"ip6","table":"filter","chain":"WSLOUTPUT","handle":2,"expr":[{"counter":{"packets":0,"bytes":0}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}]}},{"rule":{"family":"ip6","table":"filter","chain":"DOCKER-FORWARD","handle":23,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-CT"}}]}},{"rule":{"family":"ip6","table":"filter","chain":"DOCKER-FORWARD","handle":22,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-ISOLATION-STAGE-1"}}]}},{"rule":{"family":"ip6","table":"filter","chain":"DOCKER-FORWARD","handle":21,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-BRIDGE"}}]}},{"rule":{"family":"ip6","table":"filter","chain":"FORWARD","handle":24,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-USER"}}]}},{"rule":{"family":"ip6","table":"filter","chain":"FORWARD","handle":20,"expr":[{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER-FORWARD"}}]}},{"table":{"family":"ip6","name":"nat","handle":4}},{"chain":{"family":"ip6","table":"nat","name":"WSLPOSTROUTING","handle":1,"type":"nat","hook":"postrouting","prio":99,"policy":"accept"}},{"chain":{"family":"ip6","table":"nat","name":"PREROUTING","handle":9,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"chain":{"family":"ip6","table":"nat","name":"OUTPUT","handle":11,"type":"nat","hook":"output","prio":-100,"policy":"accept"}},{"chain":{"family":"ip6","table":"nat","name":"DOCKER","handle":13}},{"rule":{"family":"ip6","table":"nat","chain":"WSLPOSTROUTING","handle":2,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink0"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip6","table":"nat","chain":"WSLPOSTROUTING","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink0"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip6","table":"nat","chain":"WSLPOSTROUTING","handle":4,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink1"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip6","table":"nat","chain":"WSLPOSTROUTING","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink1"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip6","table":"nat","chain":"WSLPOSTROUTING","handle":6,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink2"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip6","table":"nat","chain":"WSLPOSTROUTING","handle":7,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"uplink2"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":{"range":[1,65535]}}},{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}},{"counter":{"packets":0,"bytes":0}},{"masquerade":{"port":{"range":[40000,41000]}}}]}},{"rule":{"family":"ip6","table":"nat","chain":"PREROUTING","handle":14,"expr":[{"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER"}}]}},{"rule":{"family":"ip6","table":"nat","chain":"OUTPUT","handle":15,"expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"ip6","field":"daddr"}},"right":"::1"}},{"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"DOCKER"}}]}},{"table":{"family":"ip","name":"raw","handle":5}},{"chain":{"family":"ip","table":"raw","name":"PREROUTING","handle":1,"type":"filter","hook":"prerouting","prio":-300,"policy":"accept"}},{"rule":{"family":"ip","table":"raw","chain":"PREROUTING","handle":4,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.4"}},{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}},{"rule":{"family":"ip","table":"raw","chain":"PREROUTING","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.5"}},{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}},{"rule":{"family":"ip","table":"raw","chain":"PREROUTING","handle":6,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.6"}},{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}},{"rule":{"family":"ip","table":"raw","chain":"PREROUTING","handle":7,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.7"}},{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-fixture0"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}}]}'
FILTER_NATIVE_FIXTURE = "# Table `filter' contains incompatible base-chains, use 'nft' tool to list them.\n# Generated by iptables-save v1.8.10 (nf_tables) on Mon Jan 01 00:00:00 2024\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:DOCKER - [0:0]\n:DOCKER-BRIDGE - [0:0]\n:DOCKER-CT - [0:0]\n:DOCKER-FORWARD - [0:0]\n:DOCKER-INTERNAL - [0:0]\n:DOCKER-ISOLATION-STAGE-1 - [0:0]\n:DOCKER-ISOLATION-STAGE-2 - [0:0]\n:DOCKER-USER - [0:0]\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n-A DOCKER -d 192.0.2.5/32 ! -i br-fixture0 -o br-fixture0 -p tcp -m tcp --dport 80 -j ACCEPT\n-A DOCKER ! -i br-fixture0 -o br-fixture0 -j DROP\n-A DOCKER ! -i docker0 -o docker0 -j DROP\n-A DOCKER-BRIDGE -o br-fixture0 -j DOCKER\n-A DOCKER-BRIDGE -o docker0 -j DOCKER\n-A DOCKER-CT -o br-fixture0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A DOCKER-CT -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A DOCKER-FORWARD -j DOCKER-CT\n-A DOCKER-FORWARD -j DOCKER-ISOLATION-STAGE-1\n-A DOCKER-FORWARD -j DOCKER-BRIDGE\n-A DOCKER-FORWARD -i br-fixture0 -j ACCEPT\n-A DOCKER-FORWARD -i docker0 -j ACCEPT\n-A DOCKER-ISOLATION-STAGE-1 -i br-fixture0 ! -o br-fixture0 -j DOCKER-ISOLATION-STAGE-2\n-A DOCKER-ISOLATION-STAGE-1 -i docker0 ! -o docker0 -j DOCKER-ISOLATION-STAGE-2\n-A DOCKER-ISOLATION-STAGE-2 -o docker0 -j DROP\n-A DOCKER-ISOLATION-STAGE-2 -o br-fixture0 -j DROP\nCOMMIT\n# Completed on Mon Jan 01 00:00:00 2024\n"

def native_fixture():
    return h.json.loads(NATIVE_FIXTURE)


def native_own(bridge, handle):
    return {'rule':dict(family='ip',table='filter',chain='FORWARD',handle=handle,comment=C,
        expr=[{'match':{'op':'==','left':{'meta':{'key':'iifname'}},'right':bridge}},
              {'match':{'op':'==','left':{'meta':{'key':'oifname'}},'right':bridge}},
              {'xt':{'type':'match','name':'physdev'}}, {'counter':{'packets':0,'bytes':0}}, {'accept':None}])}


def nft_for_filter(lines):
    value = native_fixture()
    forward = next(r['chain'] for r in value['nftables'] if 'chain' in r and
                   (r['chain']['family'],r['chain']['table'],r['chain']['name'])==('ip','filter','FORWARD'))
    forward['policy'] = next(r[2].lower() for r in lines if r[:2]==['chain','FORWARD'])
    owned = [native_own(r[3],100+h.BRIDGES.index(r[3])) for r in h.own_rows(lines,C)]
    index = next(i for i,r in enumerate(value['nftables']) if 'rule' in r and
                 (r['rule']['family'],r['rule']['table'],r['rule']['chain'])==('ip','filter','FORWARD'))
    value['nftables'][index:index] = owned
    return h.nft_state(h.json.dumps(value).encode())


def snapshot_fixture(state):
    current = copy.deepcopy(state)
    current['nft'] = nft_for_filter(current['filter'])
    return current


def table(extra=()):
    body = '*filter\n:INPUT ACCEPT [1:2]\n:FORWARD DROP [3:4]\n:OUTPUT ACCEPT [0:0]\n:DOCKER-USER - [0:0]\n'
    body += '-A FORWARD -j DOCKER-USER\n-A DOCKER-USER -j RETURN\n'
    return h.filter_state((body+'\n'.join(extra)+'\nCOMMIT\n').encode())


def fixture():
    links, addresses, ports, markers, selected = [], [], {}, {}, []
    def add(name, kind, master=None):
        row = dict(ifname=name, ifindex=len(links)+1, address='02:00:00:00:00:01',
                   flags=['UP'], linkinfo=dict(info_kind=kind))
        if master: row['master'] = master
        links.append(row); return row
    add('bmr-lan', 'bridge'); add('bmr-tap0', 'tun', 'bmr-lan')
    ports['bmr-lan'] = ['bmr-tap0']
    for group in (1, 2, 3):
        b, u, d = ('bmr-s5'+k+str(group) for k in ('l', 'u', 'd'))
        add(b, 'bridge'); up, down = add(u, 'veth', 'bmr-lan'), add(d, 'veth', b)
        up['link_index'], down['link_index'] = down['ifindex'], up['ifindex']
        ports['bmr-lan'].append(u); ports[b] = [d]
        markers[b] = dict(state='ready', identity=dict(bridge=b, uplink=u, downlink=d))
    for index in range(1, 1001):
        ident = h.client_identity(dict(mac='02:42:39:00:'+f'{index>>8:02x}:{index&255:02x}',
            ip=str(h.ipaddress.IPv4Address('10.10.0.1')+index)), h.ipaddress.ip_interface('10.10.0.1/21'))
        selected.append(ident); markers[ident['namespace']] = dict(identity=ident, state='ready')
        add(ident['veth'], 'veth', ident['bridge']); ports[ident['bridge']].append(ident['veth'])
    for row in links:
        addresses.append(dict(ifname=row['ifname'], ifindex=row['ifindex'], addr_info=[]))
    return links, addresses, ports, markers, selected


def context():
    return dict(host=dict(bootId='boot'), qemu=dict(pid=10, startTicks=20),
                topology=dict(links={'bmr-lan':dict(ifindex=1,address='02:00:00:00:00:01')},ports={}),
                markerPins={'one':dict(sha256='pin')}, bridgeNetfilter={'global':'1'}, filter=table(),
                nft=nft_for_filter(table()), readLengths={label:100 for label,cap in h.SNAPSHOT_READS})


def operation(snapshots):
    for state in snapshots:
        state['nft'] = nft_for_filter(state['filter'])
    op = object.__new__(h.Operation)
    op.report = dict(journal=[]); op.save = Mock(); op.guard = Mock(); op.command = Mock(return_value=b'')
    op.snapshot = Mock(side_effect=snapshots)
    op.reader=Mock(bytes=0);op.samples=[{label:100 for label,cap in h.SNAPSHOT_READS}]
    return op


class HostBridgeFirewallTests(unittest.TestCase):
    def test_only_four_same_bridge_physdev_nonce_accept_rules_exist(self):
        for b in h.BRIDGES:
            r = h.rule(b, C)
            self.assertEqual(r[:4], ['-i', b, '-o', b])
            self.assertIn('--physdev-is-bridged', r); self.assertEqual(r[-2:], ['-j','ACCEPT'])
        self.assertEqual(h.BRIDGES,('bmr-s5l1','bmr-s5l2','bmr-s5l3','bmr-lan'))
        for b, c in [('bmr-t1l1', C), ('docker0', C), ('bmr-lan', 'old-comment')]:
            with self.subTest(b=b,c=c), self.assertRaises(ValueError): h.rule(b,c)

    def test_filter_retains_policy_docker_and_order_but_ignores_only_counters(self):
        first = table(); body = b'# Generated by iptables-save v1.8.11 (nf_tables) on Mon Oct 12 00:00:00 2026\n*filter\n:INPUT ACCEPT [2:3]\n:FORWARD DROP [99:999]\n:OUTPUT ACCEPT [1:1]\n:DOCKER-USER - [2:3]\n-A FORWARD -j DOCKER-USER\n-A DOCKER-USER -j RETURN\nCOMMIT\n# Completed on Mon Oct 12 00:00:00 2026\n'
        self.assertEqual(h.filter_state(body),first)
        self.assertEqual(h.filter_summary(first)['policies']['FORWARD'], 'DROP')
        changed=copy.deepcopy(first);changed[2][2]='ACCEPT'
        self.assertNotEqual(h.filter_summary(first)['normalizedSha256'],h.filter_summary(changed)['normalizedSha256'])
        changed=copy.deepcopy(first);changed[-2][-1]='DROP'
        self.assertNotEqual(h.filter_summary(first)['dockerScopeSha256'],h.filter_summary(changed)['dockerScopeSha256'])

    def test_original32mib_reserve_boundary_observed_growth_and_unknown_sizes_refuse_before_write(self):
        sample={label:100 for label,cap in h.SNAPSHOT_READS}
        initial=h.reader_projection([sample],0,9,4)
        used=h.MAX_BYTES-initial['projectedPeakReservedBytes']
        exact=h.reader_projection([sample],used,9,4)
        self.assertEqual(exact['projectedPeakReservedBytes'],h.MAX_BYTES)
        self.assertTrue(exact['sufficient']);self.assertFalse(exact['futureGrowthGuaranteed'])
        self.assertFalse(h.reader_projection([sample],used+1,9,4)['sufficient'])
        key=h.SNAPSHOT_READS[0][0];grown=copy.deepcopy(sample);grown[key]=101
        self.assertFalse(h.reader_projection([sample,grown],used,9,4)['sufficient'])
        for bad in ({},{**sample,'extra':1},{**sample,key:True},{**sample,key:8*1024**2+1}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):h.reader_projection([bad],0,9,4)
        before=context();op=operation([before]);op.reader.bytes=h.MAX_BYTES
        with self.assertRaises(ValueError):op.write('insert','bmr-s5l1',C,before)
        op.command.assert_not_called();self.assertEqual(op.report['journal'],[])
        self.assertFalse(op.report['readerBudgetPlans'][0]['sufficient'])

    def test_incomplete_unread_duplicate_or_foreign_nonce_records_refuse(self):
        for raw in [b'',b'*filter\nCOMMIT\n',b'*filter\n:FORWARD DROP [x:2]\nCOMMIT\n',b'*filter\n:FORWARD DROP [0:0]\nCOMMIT\nCOMMIT\n',
                    b'# error unread\n*filter\n:FORWARD DROP [0:0]\nCOMMIT\n',
                    b'*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:INPUT DROP [0:0]\nCOMMIT\n',
                    b'*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A UNKNOWN -j ACCEPT\nCOMMIT\n']:
            with self.subTest(raw=raw),self.assertRaises(ValueError):h.filter_state(raw)
        r=['-A','FORWARD',*h.rule('bmr-lan',C)]
        for rows in [table()+[r,r],table()+[['-A','OUTPUT',*h.rule('bmr-lan',C)]],table()+[['-A','FORWARD','--comment',C,'-j','ACCEPT']]]:
            with self.subTest(rows=rows[-2:]),self.assertRaises(ValueError):h.own_rows(rows,C)

    def test_full1000_ready_markers_typed_links_edges_and_exact_port_sets(self):
        args=fixture(); got=h.owned_topology(*args)
        self.assertEqual(len(got['ports']['bmr-s5l1']),401)
        self.assertEqual(len(got['ports']['bmr-s5l3']),201)
        self.assertEqual(len(got['links']),1011)
        self.assertEqual(set(got['ports']['bmr-lan']),{'bmr-tap0','bmr-s5u1','bmr-s5u2','bmr-s5u3'})

    def test_fixed_ip_dev_master_address_selectors_reject_ignored_filter_duplicate_or_extra(self):
        for bad in (None,'ignored-dev','ignored-master','duplicate','extra'):
            links,addresses,ports,markers,selected=fixture();op=object.__new__(h.Operation);calls=[]
            def command(label,name,args,cap):
                calls.append((label,name,args,cap));bridge=args[-1]
                if args[:3]==['-d','-j','link']:
                    if args[-2]=='dev':rows=[r for r in links if r['ifname']==bridge]
                    else:rows=[r for r in links if r.get('master')==bridge]
                    if bridge==h.BRIDGES[0]:
                        if bad=='ignored-dev' and args[-2]=='dev':rows=links
                        elif bad=='ignored-master' and args[-2]=='master':rows=links
                        elif bad=='duplicate' and args[-2]=='master':rows=[*rows,copy.deepcopy(rows[0])]
                        elif bad=='extra' and args[-2]=='master':
                            extra=copy.deepcopy(rows[0]);extra.update(ifname='foreign0',ifindex=99999);rows=[*rows,extra]
                else:rows=[r for r in addresses if r['ifname']==bridge]
                return h.json.dumps(rows).encode()
            op.command=Mock(side_effect=command)
            def observe():
                current,addr=op.owned_links();return h.owned_topology(current,addr,ports,markers,selected)
            if bad is None:
                self.assertEqual(len(observe()['links']),1011);self.assertEqual(len(calls),12)
                self.assertEqual([r[2][-1] for r in calls],[b for b in h.BRIDGES for unused in range(3)])
                self.assertTrue(all(r[1]=='ip' and r[3]==2*1024**2 for r in calls))
            else:
                with self.subTest(bad=bad),self.assertRaises(ValueError):observe()

    def test_same_name_wrong_type_master_peer_address_or_foreign_port_refuse(self):
        for kind in ('kind','master','peer','host-ip','port','missing','duplicate','mac','down'):
            args=copy.deepcopy(fixture()); links,addresses,ports,markers,selected=args
            row=next(r for r in links if r['ifname']=='bmr-s5u1')
            if kind=='kind':row['linkinfo']['info_kind']='dummy'
            elif kind=='master':row['master']='docker0'
            elif kind=='peer':row['link_index']+=99
            elif kind=='host-ip':addresses[0]['addr_info']=[dict(family='inet',local='10.0.0.1')]
            elif kind=='port':ports['bmr-s5l1'].append('foreign0')
            elif kind=='missing':links.pop()
            elif kind=='duplicate':links.append(copy.deepcopy(links[0]))
            elif kind=='mac':row['address']='unread'
            elif kind=='down':row['flags']=[]
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.owned_topology(*args)

    def test_creation_marker_partial_wrong_ip_mac_or_identity_set_refuse(self):
        for kind in ('state','marker','ip','mac','duplicate'):
            args=copy.deepcopy(fixture());links,addresses,ports,markers,selected=args
            if kind=='state':markers['bmr-s5c0001']['state']='creating'
            elif kind=='marker':markers['bmr-s5c0001']['identity']['gateway']='10.10.0.2'
            elif kind=='ip':selected[0]['ip']='192.168.1.2'
            elif kind=='mac':selected[0]['mac']='00:42:39:00:00:01'
            elif kind=='duplicate':selected[1]=copy.deepcopy(selected[0])
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.owned_topology(*args)

    def test_boot_netns_ifindex_mac_ports_marker_and_nf_context_drift_refuse(self):
        first=context()
        first['host']['networkNamespace']='net:[100]'
        first['topology']['ports']={'bmr-lan':['bmr-tap0']}
        for path,value in [(('host','bootId'),'newboot'),(('host','networkNamespace'),'net:[200]'),
                           (('qemu','startTicks'),21),(('topology','links','bmr-lan','ifindex'),2),
                           (('topology','links','bmr-lan','address'),'02:00:00:00:00:02'),
                           (('topology','ports','bmr-lan'),['foreign0']),
                           (('markerPins','one','sha256'),'changed'),(('bridgeNetfilter','global'),'0')]:
            second=copy.deepcopy(first);target=second
            for key in path[:-1]:target=target[key]
            target[path[-1]]=value
            with self.subTest(path=path),self.assertRaises(ValueError):h.same_context(second,first)
        # Counter drift does not turn stable physical identity into a refusal.
        second=copy.deepcopy(first);second['forwardCounters']='new packet counters'
        h.same_context(second,first)

    def test_insert_journals_before_dispatch_and_retains_global_and_docker_rules(self):
        before=context();after=copy.deepcopy(before)
        owned=['-A','FORWARD',*h.rule('bmr-s5l1',C)];after['filter'].insert(-1,owned)
        op=operation([before,after])
        def dispatch(*_):
            self.assertEqual(op.report['journal'][0]['attempted'],True)
            self.assertFalse(op.report['journal'][0]['commandComplete'])
        op.command.side_effect=dispatch
        self.assertTrue(op.write('insert','bmr-s5l1',C,before))
        self.assertTrue(op.report['journal'][0]['verified'])
        self.assertEqual(h.protected(after['filter'],C),before['filter'])
        self.assertEqual(op.command.call_args.args[2][:7],['-w','5','-t','filter','-I','FORWARD','1'])

    def test_insert_refuses_concurrent_policy_or_docker_change_without_dispatch(self):
        before=context()
        for changed in ('policy','docker','same-rule'):
            current=copy.deepcopy(before)
            if changed=='policy':current['filter'][2][2]='ACCEPT'
            elif changed=='docker':current['filter'][-2][-1]='DROP'
            else:current['filter'].insert(-1,['-A','FORWARD',*h.rule('bmr-s5l1',C)])
            op=operation([current])
            with self.subTest(changed=changed),self.assertRaises(ValueError):op.write('insert','bmr-s5l1',C,before)
            op.command.assert_not_called();self.assertEqual(op.report['journal'],[])

    def test_rollback_deletes_only_exact_owned_rule_and_preserves_unrelated_changes(self):
        baseline=context();current=copy.deepcopy(baseline)
        current['filter'].insert(-1,['-A','FORWARD','-i','unrelated0','-j','ACCEPT'])
        current['filter'].insert(-1,['-A','FORWARD',*h.rule('bmr-s5l1',C)])
        after=copy.deepcopy(current);after['filter']=h.protected(after['filter'],C)
        op=operation([current,after])
        self.assertTrue(op.write('delete','bmr-s5l1',C,baseline))
        self.assertEqual(op.command.call_args.args[2],['-w','5','-t','filter','-D','FORWARD',*h.rule('bmr-s5l1',C)])
        self.assertIn(['-A','FORWARD','-i','unrelated0','-j','ACCEPT'],after['filter'])
        self.assertFalse(operation([after]).write('delete','bmr-s5l1',C,baseline))

    def test_failed_dispatch_is_not_retried_or_reported_verified(self):
        before=context();op=operation([before]);op.command.side_effect=TimeoutError('bounded child expired')
        with self.assertRaises(TimeoutError):op.write('insert','bmr-s5l1',C,before)
        self.assertEqual(op.command.call_count,1)
        self.assertEqual(len(op.report['journal']),1)
        self.assertFalse(op.report['journal'][0]['commandComplete'])
        self.assertNotIn('verified',op.report['journal'][0])

    def test_first_insert_then_second_failure_restores_only_existing_rule_and_keeps_foreign(self):
        state=context();before=copy.deepcopy(state);calls=[]
        def make():
            op=operation([]);op.snapshot=Mock(side_effect=lambda:snapshot_fixture(state))
            def dispatch(label,name,args,cap):
                calls.append(copy.deepcopy(args))
                bridge=args[args.index('-i')+1];owned=['-A','FORWARD',*h.rule(bridge,C)]
                if '-I' in args:
                    if bridge==h.BRIDGES[1]:raise TimeoutError('second dispatch failed before apply')
                    state['filter'].insert(-1,owned)
                else:state['filter'].remove(owned)
                return b''
            op.command=Mock(side_effect=dispatch);return op
        enable=make()
        with self.assertRaises(TimeoutError):
            for bridge in h.BRIDGES:enable.write('insert',bridge,C,before)
        self.assertEqual(len(calls),2)
        self.assertTrue(enable.report['journal'][0]['verified'])
        self.assertFalse(enable.report['journal'][1]['commandComplete'])
        self.assertEqual(len(h.own_rows(state['filter'],C)),1)
        foreign=['-A','FORWARD','-i','unrelated0','-j','ACCEPT']
        state['filter'].insert(-1,foreign)
        # A pre-existing unrelated policy/rule change is preserved by exact deletion.
        state['filter'][2][2]='ACCEPT'
        restore=make();start=len(calls)
        h.restore_attempt(restore,dict(phase='enable',journal=enable.report['journal']),copy.deepcopy(state),C)
        self.assertEqual(calls[start:],[['-w','5','-t','filter','-D','FORWARD',*h.rule('bmr-s5l1',C)]])
        self.assertEqual(h.own_rows(state['filter'],C),[])
        self.assertIn(foreign,state['filter']);self.assertEqual(state['filter'][2][2],'ACCEPT')
        self.assertEqual(len(restore.report['journal']),1)

    def test_restore_requires_exact_up_to_four_attempt_prefix_and_refuses_unjournaled_rule(self):
        base=context()
        def row(b):return dict(action='insert',bridge=b,attempted=True,
            argv=['-w','5','-t','filter','-I','FORWARD','1',*h.rule(b,C)])
        for journal in ([],[row('bmr-lan')],[row('bmr-s5l1')]*2,[row('bmr-s5l1'),row('bmr-lan'),row('bmr-lan')],
                        [row(b) for b in h.BRIDGES]+[row('bmr-lan')]):
            op=operation([])
            with self.subTest(journal=journal),self.assertRaises(ValueError):
                h.restore_attempt(op,dict(phase='enable',journal=journal),base,C)
            op.snapshot.assert_not_called();op.command.assert_not_called()
        current=copy.deepcopy(base);current['filter'].insert(-1,['-A','FORWARD',*h.rule('bmr-lan',C)])
        op=operation([])
        with self.assertRaises(ValueError):h.restore_attempt(op,dict(phase='enable',journal=[row('bmr-s5l1')]),current,C)
        op.command.assert_not_called()

    def test_postwrite_foreign_change_or_missing_exact_rule_invalidates_receipt(self):
        before=context()
        for kind in ('missing','foreign','identity'):
            after=copy.deepcopy(before)
            if kind!='missing':after['filter'].insert(-1,['-A','FORWARD',*h.rule('bmr-s5l1',C)])
            if kind=='foreign':after['filter'].insert(-1,['-A','FORWARD','-j','DROP'])
            if kind=='identity':after['topology']={'replacement':True}
            op=operation([before,after])
            with self.subTest(kind=kind),self.assertRaises(ValueError):op.write('insert','bmr-s5l1',C,before)
            self.assertTrue(op.report['journal'][0]['commandComplete'])
            self.assertNotIn('verified',op.report['journal'][0])

    def test_guard_checks_real_lease_sources_host_qemu_and_deadline_before_write(self):
        op=object.__new__(h.Operation);op.profile={'profilePath':'profile'};op.lease=9
        op.reader=Mock(deadline=100);op.sources={'x':'sha'};op.profile_pin={'x':1}
        op.forwarding_pin={'path':'proof','x':2};op.host={'boot':'a'};op.qemu={'pid':10};op.vm=Mock()
        with patch.object(h.time,'monotonic',return_value=1),patch.object(h,'verify_target_lock') as lease, \
                patch.object(h,'source_hashes',return_value=op.sources), \
                patch.object(h,'read_file',side_effect=[(b'',op.profile_pin),(b'',op.forwarding_pin)]), \
                patch.object(h,'host_identity',return_value=op.host),patch.object(h,'qemu_epoch',return_value=op.qemu):
            op.guard();lease.assert_called_once_with(op.profile,9);op.vm.ownership.assert_called_once()
        with patch.object(h.time,'monotonic',return_value=101),patch.object(h,'verify_target_lock'):
            with self.assertRaises(TimeoutError):op.guard()


    def test_main_proc_identity_command_at_both_ends_and_strict_two_line_refusals(self):
        command = '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id'
        boot = '489360fb-7d48-43e6-920d-a5036803542f'
        valid = ('bm-scale-s500\n'+boot+'\n').encode()
        invalid = (b'', (boot+'\n').encode(), ('other\n'+boot+'\n').encode(),
                   b'bm-scale-s500\nwrong-boot\n', valid+b'extra\n')
        cases = [('valid', None, valid)]
        cases += [(phase, index, raw) for phase in ('opening', 'closing')
                  for index, raw in enumerate(invalid)]
        for phase, index, raw in cases:
            with self.subTest(phase=phase, invalid=index), tempfile.TemporaryDirectory() as folder:
                state = context(); state['bridgeNetfilter']['bridgeNF'] = '1'; state['filterSummary'] = h.filter_summary(state['filter'])
                op = Mock(); op.sources = {}; op.reader.tools = {}; op.reader.records = []
                op.reader.close.return_value = {'stopped': True}
                op.snapshot.side_effect = [copy.deepcopy(state), copy.deepcopy(state)]
                calls = []; saved = []
                def guest_read(label, actual):
                    self.assertEqual(actual, command)
                    calls.append(label)
                    if phase == 'opening' and label == 'host-firewall-guest-identity': return raw
                    if phase == 'closing' and label == 'host-firewall-guest-closing': return raw
                    return valid
                op.vm.read.side_effect = guest_read
                argv = ['host-bridge-firewall.py', '--phase', 'observe', '--profile', 'profile',
                        '--forwarding-proof', 'proof', '--forwarding-proof-sha256', 'f'*64,
                        '--out', str(pathlib.Path(folder)/'out')]
                with patch('sys.argv', argv), patch.object(h.os, 'geteuid', return_value=0), \
                        patch.object(h, 'load_profile', return_value={}), patch.object(h, 'scale_profile'), \
                        patch.object(h, 'read_file', return_value=(b'{}', {'sha256': 'f'*64})), \
                        patch.object(h, 'decode', return_value={'guestBootId': boot}), \
                        patch.object(h, 'target_lock', return_value=contextlib.nullcontext(9)), \
                        patch.object(h, 'Operation', return_value=op), patch.object(h, 'validate_forwarding'), \
                        patch.object(h, 'source_hashes', return_value={}), \
                        patch.object(h, 'save_report', side_effect=lambda path, report: saved.append(copy.deepcopy(report))), \
                        patch('builtins.print'):
                    code = h.main()
                self.assertEqual(code, 0 if phase == 'valid' else 1)
                self.assertEqual(len(saved), 1)
                self.assertEqual(saved[0]['complete'], phase == 'valid')
                self.assertFalse(saved[0]['writeAttempted']); self.assertFalse(saved[0]['applied'])
                self.assertEqual(saved[0]['journal'], [])
                self.assertTrue(saved[0]['sourceUnchanged']); self.assertTrue(saved[0]['ownedChildClosure']['stopped'])
                op.command.assert_not_called()
                if phase == 'opening':
                    self.assertEqual(calls, ['host-firewall-guest-identity']); op.snapshot.assert_not_called()
                    self.assertIn('guest identity/boot differs', saved[0]['error'])
                else:
                    self.assertEqual(calls, ['host-firewall-guest-identity', 'host-firewall-guest-closing'])
                    self.assertEqual(op.snapshot.call_count, 2)
                    if phase == 'closing': self.assertIn('guest identity/boot closing drift', saved[0]['error'])

    def test_actual_same_netns_peer_names_main_selectors_and_conflicting_evidence_refuse(self):
        operation_class = h.Operation
        boot = '489360fb-7d48-43e6-920d-a5036803542f'
        command = '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id'
        # Exact six same-netns peer shapes observed in Ubuntu ip -d -j output.
        pairs = [('bmr-s5d1',2517,'bmr-s5u1',2518),
                 ('bmr-s5d2',2920,'bmr-s5u2',2921), ('bmr-s5d3',3323,'bmr-s5u3',3324)]
        cases = ('name-only','agreeing-dual','index-only','wrong-name','wrong-index',
                 'conflicting-name','missing-peer','one-direction','foreign-namespace',
                 'bool-index','float-index','self-peer','wrong-kind','wrong-master','duplicate-index')
        for kind in cases:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as folder:
                links, addresses, ports, markers, selected = fixture()
                by_name = {row['ifname']: row for row in links}
                for dn,di,un,ui in pairs:
                    down,up = by_name[dn],by_name[un]
                    down['ifindex'],up['ifindex'] = di,ui
                    down.pop('link_index');up.pop('link_index')
                    down['link'],up['link'] = un,dn
                    if kind in ('agreeing-dual','index-only'):
                        down['link_index'],up['link_index'] = ui,di
                        if kind == 'index-only': down.pop('link');up.pop('link')
                up,down = by_name['bmr-s5u1'],by_name['bmr-s5d1']
                if kind == 'wrong-name': up['link'] = 'bmr-s5d2'
                elif kind == 'wrong-index': up['link_index'] = 2920
                elif kind == 'conflicting-name': up['link_index'] = down['ifindex'];up['link'] = 'bmr-s5d2'
                elif kind == 'missing-peer': up.pop('link');down.pop('link')
                elif kind == 'one-direction': down.pop('link')
                elif kind == 'foreign-namespace': up['link_netnsid'] = 0
                elif kind == 'bool-index': up['link_index'] = True
                elif kind == 'float-index': up['link_index'] = float(down['ifindex'])
                elif kind == 'self-peer': up['link'] = up['ifname']
                elif kind == 'wrong-kind': up['linkinfo']['info_kind'] = 'dummy'
                elif kind == 'wrong-master': up['master'] = 'docker0'
                elif kind == 'duplicate-index': up['ifindex'] = down['ifindex']
                good = kind in ('name-only','agreeing-dual','index-only')
                selector_calls = []; guest_calls = []; saved = []
                def selector(label, name, argv, cap):
                    self.assertEqual(name, 'ip');self.assertEqual(cap, 2*1024**2)
                    selector_calls.append((label, argv))
                    bridge = argv[-1]
                    if argv[2] == 'addr': rows = [r for r in addresses if r['ifname'] == bridge]
                    elif argv[-2] == 'dev': rows = [r for r in links if r['ifname'] == bridge]
                    else: rows = [r for r in links if r.get('master') == bridge]
                    return h.json.dumps(rows).encode()
                def snapshot():
                    reader = object.__new__(operation_class);reader.command = Mock(side_effect=selector)
                    current,addr = reader.owned_links()
                    topology = h.owned_topology(current,addr,ports,markers,selected)
                    state = context();state['topology'] = topology
                    state['filterSummary'] = h.filter_summary(state['filter'])
                    state['bridgeNetfilter']['bridgeNF'] = '1'
                    return state
                def guest(label, actual):
                    self.assertEqual(actual, command);guest_calls.append(label)
                    return ('bm-scale-s500\n'+boot+'\n').encode()
                op = Mock();op.sources = {};op.reader.tools = {};op.reader.records = []
                op.reader.close.return_value = {'stopped': True};op.snapshot.side_effect = snapshot
                op.vm.read.side_effect = guest
                argv = ['host-bridge-firewall.py','--phase','observe','--profile','profile',
                        '--forwarding-proof','proof','--forwarding-proof-sha256','f'*64,
                        '--out',str(pathlib.Path(folder)/'out')]
                with patch('sys.argv', argv),patch.object(h.os,'geteuid',return_value=0), \
                        patch.object(h,'load_profile',return_value={}),patch.object(h,'scale_profile'), \
                        patch.object(h,'read_file',return_value=(h.json.dumps({'guestBootId':boot}).encode(),{'sha256':'f'*64})), \
                        patch.object(h,'target_lock',return_value=contextlib.nullcontext(9)), \
                        patch.object(h,'Operation',return_value=op),patch.object(h,'validate_forwarding'), \
                        patch.object(h,'source_hashes',return_value={}), \
                        patch.object(h,'save_report',side_effect=lambda path,report:saved.append(copy.deepcopy(report))), \
                        patch('builtins.print'):
                    code = h.main()
                self.assertEqual(code,0 if good else 1, saved[0].get('error'))
                self.assertEqual(saved[0]['complete'],good);self.assertFalse(saved[0]['writeAttempted'])
                self.assertEqual(saved[0]['journal'],[]);op.command.assert_not_called()
                self.assertTrue(saved[0]['sourceUnchanged']);self.assertTrue(saved[0]['ownedChildClosure']['stopped'])
                self.assertEqual(len(selector_calls),24 if good else 12)
                if good:
                    self.assertEqual(guest_calls,['host-firewall-guest-identity','host-firewall-guest-closing'])
                    self.assertEqual(len(saved[0]['before']['topology']['links']),1011)
                    self.assertEqual(saved[0]['before']['topology'],saved[0]['after']['topology'])
                    for dn,di,un,ui in pairs:
                        stamp = saved[0]['before']['topology']['links'][un]
                        self.assertEqual(stamp['ifindex'],ui)
                        self.assertEqual(stamp['link'],None if kind=='index-only' else dn)
                else:
                    self.assertEqual(guest_calls,['host-firewall-guest-identity'])
                    self.assertIn('ValueError:',saved[0]['error']);self.assertNotIn('before',saved[0])

    def test_full_native_actual_schema_preserves_all_objects_handles_order_and_opaque_expressions(self):
        original = native_fixture(); current = h.nft_state(h.json.dumps(original).encode())
        self.assertEqual(len(current),87)
        self.assertEqual(sum('chain' in r for r in current),30)
        self.assertEqual(sum('rule' in r for r in current),51)
        changed = copy.deepcopy(original)
        for wrapper in changed['nftables']:
            for expr in wrapper.get('rule',{}).get('expr',[]):
                if 'counter' in expr: expr['counter'] = dict(packets=123,bytes=456)
        self.assertEqual(h.nft_state(h.json.dumps(changed).encode()),current)
        for kind in ('native-mark','native-policy','docker-expr','handle','order','opaque'):
            value=copy.deepcopy(original);rows=value['nftables']
            if kind=='native-mark':
                rule=next(r['rule'] for r in rows if 'rule' in r and r['rule']['chain']=='WSLOUTPUT')
                rule['expr'][-1]['mangle']['value']=2
            elif kind=='native-policy':
                row=next(r['chain'] for r in rows if 'chain' in r and r['chain'].get('hook')=='output')
                row['policy']='drop'
            elif kind=='docker-expr':
                row=next(r['rule'] for r in rows if 'rule' in r and r['rule']['chain']=='DOCKER')
                row['expr'][-1]={'drop':None}
            elif kind=='handle':
                next(r['rule'] for r in rows if 'rule' in r)['handle']=999
            elif kind=='order':
                indices=[i for i,r in enumerate(rows) if 'rule' in r and r['rule']['chain']=='DOCKER-FORWARD']
                rows[indices[0]],rows[indices[1]]=rows[indices[1]],rows[indices[0]]
            else:
                row=next(r['rule'] for r in rows if any('xt' in x for x in r.get('rule',{}).get('expr',[])))
                next(x['xt'] for x in row['expr'] if 'xt' in x)['name']='changed-extension'
            with self.subTest(kind=kind):self.assertNotEqual(h.nft_state(h.json.dumps(value).encode()),current)

    def test_native_malformed_duplicate_unread_and_noninteger_counters_refuse(self):
        for kind in ('missing-meta','extra-top','unknown-object','duplicate-handle','missing-chain',
                     'counter-bool','counter-float','counter-negative','counter-extra','counter-missing','handle-bool'):
            value=native_fixture();rows=value['nftables'];rule=next(r['rule'] for r in rows if 'rule' in r)
            counter=next(e['counter'] for e in rule['expr'] if 'counter' in e)
            if kind=='missing-meta':rows.pop(0)
            elif kind=='extra-top':value['unread']=[]
            elif kind=='unknown-object':rows.append({'set':dict(family='ip',table='filter',name='new',handle=999)})
            elif kind=='duplicate-handle':rows.append(copy.deepcopy(next(r for r in rows if 'rule' in r)))
            elif kind=='missing-chain':rule['chain']='UNREAD'
            elif kind=='counter-bool':counter['packets']=True
            elif kind=='counter-float':counter['packets']=1.0
            elif kind=='counter-negative':counter['bytes']=-1
            elif kind=='counter-extra':counter['unknown']=0
            elif kind=='counter-missing':counter.pop('bytes')
            else:rule['handle']=True
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.nft_state(h.json.dumps(value).encode())
        for body in (b'',b'{}',b'{"nftables":[]}'):
            with self.subTest(body=body),self.assertRaises(ValueError):h.nft_state(body)

    def test_incompatible_warning_requires_full_native_and_empty_synthetic_chains_are_not_policies(self):
        raw=FILTER_NATIVE_FIXTURE.encode();native=h.nft_state(h.json.dumps(native_fixture()).encode())
        with self.assertRaises(ValueError):h.filter_state(raw)
        lines=h.filter_state(raw,native)
        self.assertEqual(h.filter_summary(lines)['policies']['FORWARD'],'DROP')
        self.assertFalse(any(r.get('chain',{}).get('name')=='OUTPUT' and r['chain']['family']=='ip'
                             and r['chain']['table']=='filter' for r in native))
        self.assertTrue(any(r.get('chain',{}).get('name')=='WSLOUTPUT' for r in native))
        for altered in (raw.replace(b':OUTPUT ACCEPT',b':OUTPUT DROP'),
                        raw.replace(b'COMMIT',b'-A OUTPUT -j ACCEPT\nCOMMIT'),
                        raw.replace(b'COMMIT',b'-A FORWARD -j OUTPUT\nCOMMIT'),
                        raw.replace(b'contains incompatible',b'has unknown'),
                        raw.replace(b'*filter',h.NFT_WARNING.encode()+b'\n*filter')):
            with self.subTest(altered=altered[:100]),self.assertRaises(ValueError):h.filter_state(altered,native)
        changed=copy.deepcopy(native)
        next(r['chain'] for r in changed if 'chain' in r and r['chain']['name']=='FORWARD' and r['chain']['family']=='ip')['policy']='accept'
        with self.assertRaises(ValueError):h.filter_state(raw,changed)

    def test_own_native_unique_nonce_expression_handle_and_exact_iptables_joint_view(self):
        lines=table()
        for bridge in h.BRIDGES:lines.insert(-1,['-A','FORWARD',*h.rule(bridge,C)])
        native=nft_for_filter(lines)
        self.assertEqual([b for b,r in h.nft_own_rows(native,lines,C)],list(h.BRIDGES))
        self.assertEqual(len({r['handle'] for b,r in h.nft_own_rows(native,lines,C)}),4)
        self.assertEqual(h.nft_protected(native,lines,C),nft_for_filter(table()))
        for kind in ('missing','duplicate','family','table','chain','nonce','extra-expr','wrong-input',
                     'wrong-output','physdev-extra','missing-physdev','verdict','unknown-nonce','order','iptables-flags'):
            rows=copy.deepcopy(native);text=copy.deepcopy(lines)
            wrapper=next(r for r in rows if r.get('rule',{}).get('comment')==C);row=wrapper['rule']
            if kind=='missing':rows.remove(wrapper)
            elif kind=='duplicate':rows.append(copy.deepcopy(wrapper))
            elif kind in ('family','table','chain'):row[kind]='other'
            elif kind=='nonce':row['comment']=C+'-suffix'
            elif kind=='extra-expr':row['expr'].insert(0,{'notrack':None})
            elif kind=='wrong-input':row['expr'][0]['match']['right']='docker0'
            elif kind=='wrong-output':row['expr'][1]['match']['right']='bmr-lan'
            elif kind=='physdev-extra':row['expr'][2]['xt']['flags']='unknown'
            elif kind=='missing-physdev':row['expr'].pop(2)
            elif kind=='verdict':row['expr'][-1]={'drop':None}
            elif kind=='unknown-nonce':rows[0]['metainfo']['release_name']=C
            elif kind=='order':
                indices=[i for i,r in enumerate(rows) if r.get('rule',{}).get('comment')==C]
                rows[indices[0]],rows[indices[1]]=rows[indices[1]],rows[indices[0]]
            else:next(r for r in text if C in r).remove('--physdev-is-bridged')
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.nft_own_rows(rows,text,C)

    def test_mutation_keeps_native_protected_objects_existing_handles_order_and_prefix_rollback(self):
        before=context();after=copy.deepcopy(before)
        after['filter'].insert(-1,['-A','FORWARD',*h.rule(h.BRIDGES[0],C)])
        after['nft']=nft_for_filter(after['filter'])
        h.nft_mutation(before,after,C,h.BRIDGES[0],'insert')
        later=copy.deepcopy(after);later['filter'].insert(-1,['-A','FORWARD',*h.rule(h.BRIDGES[1],C)])
        # iptables -I inserts the newer rule at the front, not at the end.
        with self.assertRaises(ValueError):h.nft_mutation(after,{**later,'nft':nft_for_filter(later['filter'])},C,h.BRIDGES[1],'insert')
        later['filter'].remove(['-A','FORWARD',*h.rule(h.BRIDGES[1],C)])
        at=next(i for i,r in enumerate(later['filter']) if r[0]=='-A')
        later['filter'].insert(at,['-A','FORWARD',*h.rule(h.BRIDGES[1],C)])
        later['nft']=nft_for_filter(later['filter']);h.nft_mutation(after,later,C,h.BRIDGES[1],'insert')
        for kind in ('mark','docker','handle','foreign-rule'):
            changed=copy.deepcopy(later)
            if kind=='handle':next(r['rule'] for r in changed['nft'] if r.get('rule',{}).get('comment')==C and r['rule']['handle']==100)['handle']=999
            elif kind=='mark':next(r['rule'] for r in changed['nft'] if 'rule' in r and r['rule']['chain']=='WSLOUTPUT')['expr'][-1]['mangle']['value']=2
            elif kind=='docker':next(r['rule'] for r in changed['nft'] if 'rule' in r and r['rule']['chain']=='DOCKER')['expr'][-1]={'drop':None}
            else:changed['nft'].append({'rule':dict(family='ip',table='filter',chain='FORWARD',handle=999,expr=[{'drop':None}])})
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.nft_mutation(after,changed,C,h.BRIDGES[1],'insert')
        deleted=copy.deepcopy(later);deleted['filter'].remove(['-A','FORWARD',*h.rule(h.BRIDGES[1],C)])
        deleted['nft']=nft_for_filter(deleted['filter']);h.nft_mutation(later,deleted,C,h.BRIDGES[1],'delete')
        proof=dict(phase='enable',journal=[dict(action='insert',bridge=b,attempted=True,
                   argv=['-w','5','-t','filter','-I','FORWARD','1',*h.rule(b,C)]) for b in h.BRIDGES[:2]])
        op=operation([]);op.write=Mock();h.restore_attempt(op,proof,later,C)
        self.assertEqual(op.write.call_args_list,[unittest.mock.call('delete',h.BRIDGES[1],C,later),
                                               unittest.mock.call('delete',h.BRIDGES[0],C,later)])

    def test_real_snapshot_dispatches_full_native_read_and_accounts_original_reserve(self):
        links,addresses,ports,markers,selected=fixture();op=object.__new__(h.Operation)
        op.guard=Mock();op.profile={'rigRoot':'/fixture'};op.forwarding={'selected':selected}
        op.reader=Mock(records=[],deadline=float('inf'));op.samples=[];op.qemu={'pid':1}
        calls=[]
        def command(label,name,args,cap=h.MAX_FILTER):
            calls.append((label,name,args,cap))
            if name=='nft':
                self.assertEqual(args,['--json','--handle','list','ruleset']);self.assertEqual(cap,h.MAX_FILTER)
                body=h.json.dumps(native_fixture()).encode()
            elif name=='iptables-save':body=FILTER_NATIVE_FIXTURE.encode()
            elif name=='iptables':body=b'bounded counters\n'
            else:
                bridge=args[-1]
                if args[2]=='addr':rows=[r for r in addresses if r['ifname']==bridge]
                elif args[-2]=='dev':rows=[r for r in links if r['ifname']==bridge]
                else:rows=[r for r in links if r.get('master')==bridge]
                body=h.json.dumps(rows).encode()
            op.reader.records.append(dict(label=str(len(calls)).zfill(3)+'-'+label,stdout={'bytes':len(body)}))
            return body
        op.command=Mock(side_effect=command)
        def marker_read(path,cap):
            name=pathlib.Path(path).stem;body=h.json.dumps(markers[name]).encode()
            return body,dict(path=str(path),identity={'uid':0},sha256=h.hashlib.sha256(body).hexdigest())
        def listing(path):return [pathlib.Path(name) for name in ports[path.parent.name]]
        with patch.object(h,'host_identity',return_value={'boot':'fixed'}),patch.object(h,'sysctls',return_value={'bridgeNF':'1'}), \
                patch.object(h,'read_file',side_effect=marker_read),patch.object(pathlib.Path,'iterdir',listing), \
                patch.object(pathlib.Path,'lstat',return_value=Mock(st_nlink=1)):
            got=op.snapshot()
        self.assertEqual([x[0] for x in calls],[x[0] for x in h.SNAPSHOT_READS])
        self.assertEqual(len(calls),27);self.assertEqual(op.guard.call_count,2)
        self.assertEqual(got['nft'],h.nft_state(h.json.dumps(native_fixture()).encode()))
        self.assertEqual(got['nftSha256'],h.digest(got['nft']))
        self.assertEqual(got['readLengths']['nft'],len(h.json.dumps(native_fixture()).encode()))
        plan=h.reader_projection(op.samples,0,9,4)
        self.assertEqual(plan['observedMaximumBytes']['nft'],got['readLengths']['nft'])
        self.assertEqual(plan['capBytes'],32*1024**2)
        self.assertEqual(len(got['topology']['links']),1011)

    def test_selector_two_mib_caps_keep_full_1011_links_and_opening_closing_reads(self):
        links, addresses, ports, markers, selected = fixture()
        op = object.__new__(h.Operation); calls = []
        def command(label, name, args, cap=h.MAX_FILTER):
            self.assertEqual(name, 'ip'); self.assertEqual(cap, 2*1024**2)
            calls.append((label, cap))
            bridge = args[-1]
            if args[2] == 'addr': rows = [r for r in addresses if r['ifname'] == bridge]
            elif args[-2] == 'dev': rows = [r for r in links if r['ifname'] == bridge]
            else: rows = [r for r in links if r.get('master') == bridge]
            return h.json.dumps(rows).encode()
        op.command = Mock(side_effect=command)
        opening = op.owned_links(); closing = op.owned_links(closing=True)
        self.assertEqual(opening, closing)
        self.assertEqual(len(h.owned_topology(*opening, ports, markers, selected)['links']), 1011)
        expected = [(label, 2*1024**2) for label, cap in h.SELECTED_READS]
        self.assertEqual(calls, expected+[(label+'-closing', cap) for label, cap in expected])
        self.assertEqual(len(calls), 24)
        self.assertEqual(dict(h.SNAPSHOT_READS)['nft'], 2*1024**2)
        self.assertEqual(dict(h.SNAPSHOT_READS)['filter'], 2*1024**2)
        self.assertEqual(dict(h.SNAPSHOT_READS)['forward-counters'], 256*1024)

    def test_recorded_three_leaf_size_projection_fits32mib_without_guaranteeing_growth(self):
        # Reproduce the closed V7 reserve refusal's total and four master sizes.
        # Remaining small records are an explicit arithmetic fixture, not raw replay.
        sample = {label: 500 for label, cap in h.SNAPSHOT_READS}
        for bridge, size in zip(h.BRIDGES, (512490, 511790, 256046, 5110)):
            sample['link-master-'+bridge] = sample['link-master-'+bridge+'-closing'] = size
        sample.update(nft=10000, filter=10000)
        sample['forward-counters'] = 1000
        sample['addr-dev-bmr-lan-closing'] += 2607581-sum(sample.values())
        self.assertEqual(sum(sample.values()), 2607581)
        self.assertTrue(all(sample[label] <= cap for label, cap in h.SNAPSHOT_READS))
        old = tuple((label, 8*1024**2 if label.startswith(('link-', 'addr-')) else cap)
                    for label, cap in h.SNAPSHOT_READS)
        with patch.object(h, 'SNAPSHOT_READS', old):
            self.assertFalse(h.reader_projection([sample], 2607581, 9, 4)['sufficient'])
        plan = h.reader_projection([sample], 2607581, 9, 4)
        self.assertTrue(plan['sufficient']); self.assertFalse(plan['futureGrowthGuaranteed'])
        self.assertEqual(plan['capBytes'], 32*1024**2)
        self.assertEqual(plan['projectedFinalBytes'], 10*2607581+4*4096)
        grown = dict(sample); grown['link-master-bmr-s5l1'] = 2*1024**2+1
        with self.assertRaises(ValueError): h.reader_projection([grown], 2607581, 9, 4)
        boundary = 32*1024**2-plan['projectedPeakReservedBytes']
        self.assertTrue(h.reader_projection([sample], 2607581+boundary, 9, 4)['sufficient'])
        self.assertFalse(h.reader_projection([sample], 2607582+boundary, 9, 4)['sufficient'])

    def test_real_two_mib_reader_boundary_and_overflow_retain_raw_and_owned_cleanup(self):
        cap = 2*1024**2
        for extra in (0, 1):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as folder:
                reader = h.Commands(folder)
                argv = [__import__('sys').executable, '-I', '-B', '-c',
                        'import sys;sys.stdout.buffer.write(b"x"*'+str(cap+extra)+')']
                if extra:
                    with self.assertRaises(ValueError): reader.read('selector-over', argv, cap)
                else: self.assertEqual(reader.read('selector-exact', argv, cap), b'x'*cap)
                row = reader.records[0]
                self.assertEqual(row['maxStdoutBytes'], cap)
                self.assertEqual(row['maxStderrBytes'], 16384)
                self.assertEqual(row['stdout']['bytes'], cap)
                self.assertEqual(row['stderr']['bytes'], 0)
                self.assertEqual(row['outputLimit'], bool(extra))
                self.assertFalse(row['timedOut']); self.assertIsNotNone(row['exit'])
                self.assertEqual(pathlib.Path(row['stdout']['path']).read_bytes(), b'x'*cap)
                self.assertEqual(row['stdout']['sha256'], h.hashlib.sha256(b'x'*cap).hexdigest())
                self.assertTrue(reader.close()['stopped']); self.assertIsNone(reader.child)
                self.assertEqual(reader.bytes, cap)



# Exact captured owned rule shape; unrelated host graph remains private.
ACTUAL_OPAQUE_OWN_ROW = {'family': 'ip', 'table': 'filter', 'chain': 'FORWARD', 'handle': 51, 'expr': [{'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'bmr-s5l1'}}, {'match': {'op': '==', 'left': {'meta': {'key': 'oifname'}}, 'right': 'bmr-s5l1'}}, {'xt': {'type': 'match', 'name': 'physdev'}}, {'xt': {'type': 'match', 'name': 'comment'}}, {'counter': {'packets': 0, 'bytes': 0}}, {'accept': None}]}


def opaque_context(bridges=()):
    """Complete sanitized graph plus the captured opaque XT-comment shape."""
    state = context()
    state['filter'].insert(next(i for i,r in enumerate(state['filter']) if r[:2]==['-A','FORWARD'])+1,
                           ['-A','FORWARD','-j','DOCKER-FORWARD'])
    at = next(i for i,r in enumerate(state['filter']) if r[:2]==['-A','FORWARD'])
    state['filter'][at:at] = [['-A','FORWARD',*h.rule(b,C)] for b in bridges]
    state['nft'] = nft_for_filter(state['filter'])
    for wrapper in state['nft']:
        row = wrapper.get('rule',{})
        if row.get('comment') == C:
            bridge = row['expr'][0]['match']['right']
            captured = copy.deepcopy(ACTUAL_OPAQUE_OWN_ROW)
            captured['handle'] = 51+h.BRIDGES.index(bridge)
            captured['expr'][0]['match']['right'] = bridge
            captured['expr'][1]['match']['right'] = bridge
            wrapper['rule'] = captured
    return state


class OpaqueCommentJointViewTests(unittest.TestCase):
    def test_captured_opaque_shape_full_graph_and_real_operation_delete_verify(self):
        original=opaque_context();current=opaque_context(h.BRIDGES[:1])
        encoded=h.json.dumps({'nftables':current['nft']}).encode()
        self.assertNotIn(C.encode(),encoded)
        current['nft']=h.nft_state(encoded)
        owned=h.nft_own_rows(current['nft'],current['filter'],C)
        self.assertEqual(owned,[(h.BRIDGES[0],ACTUAL_OPAQUE_OWN_ROW)])
        self.assertEqual(h.nft_protected(current['nft'],current['filter'],C),original['nft'])
        self.assertEqual(h.protected(current['filter'],C),original['filter'])
        h.nft_mutation(original,current,C,h.BRIDGES[0],'insert')
        op=operation([]);op.snapshot=Mock(side_effect=[current,original])
        op.command.side_effect=lambda *a:self.assertTrue(op.report['journal'][0]['attempted']) or b''
        self.assertTrue(op.write('delete',h.BRIDGES[0],C,current))
        self.assertEqual(op.command.call_args.args,('delete-bmr-s5l1','iptables',
            ['-w','5','-t','filter','-D','FORWARD',*h.rule(h.BRIDGES[0],C)],4096))
        self.assertTrue(op.report['journal'][0]['verified'])
        self.assertTrue(op.report['journal'][0]['commandComplete'])

    def test_opaque_full_cardinality_position_foreign_expression_and_schema_refuse(self):
        pristine=opaque_context(h.BRIDGES[:1])
        for kind in ('native-missing','text-extra','misordered','foreign-comment','duplicate-expression',
                     'physdev-flags','missing-comment-match','extra-comment-match','wrong-input','wrong-output',
                     'nonzero-counter','wrong-verdict','bool-handle','unknown-nonce'):
            state=copy.deepcopy(pristine);rows=state['nft'];lines=state['filter']
            index=next(i for i,w in enumerate(rows) if w.get('rule',{}).get('handle')==51)
            row=rows[index]['rule']
            if kind=='native-missing':rows.pop(index)
            elif kind=='text-extra':lines.insert(-1,['-A','FORWARD','-j','ACCEPT'])
            elif kind=='misordered':
                next_index=next(i for i in range(index+1,len(rows)) if rows[i].get('rule',{}).get('chain')=='FORWARD' and rows[i]['rule']['family']=='ip')
                rows[index],rows[next_index]=rows[next_index],rows[index]
            elif kind=='foreign-comment':row['comment']='foreign-nonce'
            elif kind=='duplicate-expression':
                duplicate=copy.deepcopy(rows[index]);duplicate['rule']['handle']=999
                duplicate['rule']['comment']='foreign-nonce';rows.insert(index+1,duplicate)
                lines.insert(next(i for i,r in enumerate(lines) if C in r)+1,
                    ['-A','FORWARD',*h.rule(h.BRIDGES[0],'bm-rig-bridge-'+'b'*32)])
            elif kind=='physdev-flags':row['expr'][2]['xt']['flags']='unknown'
            elif kind=='missing-comment-match':row['expr'].pop(3)
            elif kind=='extra-comment-match':row['expr'].insert(3,{'xt':{'type':'match','name':'comment'}})
            elif kind=='wrong-input':row['expr'][0]['match']['right']='docker0'
            elif kind=='wrong-output':row['expr'][1]['match']['right']='docker0'
            elif kind=='nonzero-counter':row['expr'][4]['counter']['packets']=1
            elif kind=='wrong-verdict':row['expr'][-1]={'drop':None}
            elif kind=='bool-handle':row['handle']=True
            else:rows[0]['metainfo']['release_name']=C
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.nft_own_rows(rows,lines,C)

        foreign=opaque_context(h.BRIDGES[:1])
        text=next(r for r in foreign['filter'] if C in r)
        text[text.index(C)]='bm-rig-bridge-'+'b'*32
        with self.assertRaises(ValueError):h.nft_own_rows(foreign['nft'],foreign['filter'],C)
        op=operation([]);op.snapshot=Mock(return_value=foreign)
        with self.assertRaises(ValueError):op.write('insert',h.BRIDGES[0],C,foreign)
        self.assertEqual(op.report['journal'],[]);op.command.assert_not_called()

    def test_opaque_prefix_rollback_order_handle_continuity_and_protected_drift_refuse(self):
        first=opaque_context(h.BRIDGES[:1]);second=opaque_context((h.BRIDGES[1],h.BRIDGES[0]))
        h.nft_mutation(first,second,C,h.BRIDGES[1],'insert')
        h.nft_mutation(second,first,C,h.BRIDGES[1],'delete')
        proof=dict(phase='enable',journal=[dict(action='insert',bridge=b,attempted=True,
            argv=['-w','5','-t','filter','-I','FORWARD','1',*h.rule(b,C)]) for b in h.BRIDGES[:2]])
        op=operation([]);op.snapshot=Mock(side_effect=[second,first,first,opaque_context()])
        h.restore_attempt(op,proof,second,C)
        self.assertEqual([r['bridge'] for r in op.report['journal']],list(reversed(h.BRIDGES[:2])))
        self.assertTrue(all(r['verified'] for r in op.report['journal']))
        mixed=copy.deepcopy(second)
        row=next(w['rule'] for w in mixed['nft'] if w.get('rule',{}).get('handle')==51)
        row['comment']=C;row['expr'].pop(3)
        self.assertEqual([b for b,r in h.nft_own_rows(mixed['nft'],mixed['filter'],C)],list(reversed(h.BRIDGES[:2])))
        for kind in ('survivor-handle','protected-docker','extra-native','reverse-owned'):
            changed=copy.deepcopy(second)
            if kind=='survivor-handle':next(w['rule'] for w in changed['nft'] if w.get('rule',{}).get('handle')==51)['handle']=1001
            elif kind=='protected-docker':next(w['rule'] for w in changed['nft'] if w.get('rule',{}).get('chain')=='DOCKER')['expr'][-1]={'drop':None}
            elif kind=='extra-native':changed['nft'].append({'rule':dict(family='ip',table='filter',chain='FORWARD',handle=999,expr=[{'drop':None}])})
            else:
                indices=[i for i,w in enumerate(changed['nft']) if w.get('rule',{}).get('handle') in (51,52)]
                changed['nft'][indices[0]],changed['nft'][indices[1]]=changed['nft'][indices[1]],changed['nft'][indices[0]]
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.nft_mutation(first,changed,C,h.BRIDGES[1],'insert')


class TopologyNormalUndoBootTests(unittest.TestCase):
    def main_fixture(self, phase, opening, closing=None, attempted=4, proof_drift=False):
        operation_class = h.Operation
        old = '489360fb-7d48-43e6-920d-a5036803542f'
        state = context(); state['filterSummary'] = h.filter_summary(state['filter'])
        for bridge in h.BRIDGES[:attempted]:
            state['filter'].insert(-1, ['-A', 'FORWARD', *h.rule(bridge, C)])
        state = snapshot_fixture(state)
        profile = {'profilePath': 'profile'}
        forwarding = {'guestBootId': old}
        forwarding_pin = {'path': 'forwarding', 'sha256': 'f'*64}
        proof = dict(phase='enable', toolHashes={'changed': 'x'} if proof_drift else {},
                     forwardingProof=forwarding_pin, comment=C, before=copy.deepcopy(state),
                     journal=[dict(action='insert', bridge=b, attempted=True,
                         argv=['-w','5','-t','filter','-I','FORWARD','1',*h.rule(b,C)])
                         for b in h.BRIDGES[:attempted]])
        calls, operations = [], []
        def read_file(path, cap):
            if path == 'forwarding': return h.json.dumps(forwarding).encode(), forwarding_pin
            if path == 'proof': return h.json.dumps(proof).encode(), {'path':'proof','sha256':'e'*64}
            self.assertEqual(path, 'profile')
            return b'{}', {'path':'profile','sha256':'p'*64}
        def factory(current_profile, out, report, value, pin, lease):
            self.assertEqual((current_profile, value, pin, lease), (profile, forwarding, forwarding_pin, 9))
            op = object.__new__(operation_class)
            op.profile, op.out, op.report, op.forwarding, op.forwarding_pin, op.lease = profile, pathlib.Path(out), report, forwarding, forwarding_pin, lease
            op.sources, op.profile_pin, op.host, op.qemu = {}, {'path':'profile','sha256':'p'*64}, state['host'], state['qemu']
            op.reader = Mock(bytes=0, deadline=h.time.monotonic()+60, records=[], tools={})
            op.reader.close.return_value = {'stopped': True}
            op.samples = [{label:100 for label,cap in h.SNAPSHOT_READS}]
            op.vm = Mock()
            def guest_read(label, command):
                self.assertEqual(command, '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id')
                return opening if label == 'host-firewall-guest-identity' else (opening if closing is None else closing)
            op.vm.read.side_effect = guest_read
            def snapshot():
                op.guard()
                return snapshot_fixture(state)
            op.snapshot = Mock(side_effect=snapshot)
            def command(label, executable, args, cap=4096):
                self.assertEqual(executable, 'iptables'); self.assertEqual(cap,4096)
                self.assertEqual(args[:6], ['-w','5','-t','filter','-D','FORWARD'])
                calls.append(copy.deepcopy(args))
                bridge=args[args.index('-i')+1]
                state['filter'].remove(['-A','FORWARD',*h.rule(bridge,C)])
                return b''
            op.command = Mock(side_effect=command)
            operations.append(op)
            return op
        with tempfile.TemporaryDirectory() as folder:
            out = pathlib.Path(folder)/'out'
            argv = ['host-bridge-firewall.py','--phase',phase,'--profile','profile',
                    '--forwarding-proof','forwarding','--forwarding-proof-sha256','f'*64,'--out',str(out)]
            if phase != 'observe': argv += ['--shared-host-approved','--proof','proof','--proof-sha256','e'*64]
            with patch('sys.argv',argv), patch.object(h.os,'geteuid',return_value=0), \
                    patch.object(h,'load_profile',return_value=profile),patch.object(h,'scale_profile'), \
                    patch.object(h,'read_file',side_effect=read_file),patch.object(h,'validate_forwarding'), \
                    patch.object(h,'target_lock',return_value=contextlib.nullcontext(9)), \
                    patch.object(h,'Operation',side_effect=factory),patch.object(h,'source_hashes',return_value={}), \
                    patch.object(h,'host_identity',side_effect=lambda:copy.deepcopy(state['host'])), \
                    patch.object(h,'qemu_epoch',side_effect=lambda p:copy.deepcopy(state['qemu'])), \
                    patch.object(h,'verify_target_lock') as lock_guard,patch('builtins.print'):
                code = h.main()
            result = h.json.loads((out/'result.json').read_bytes())
        return code, result, calls, operations[0], lock_guard

    def test_restore_after_valid_changed_guest_boot_keeps_real_guard_exact_deletes_and_writer(self):
        current='bm-scale-s500\n51f912bb-ce71-4938-94bc-2640a187663d\n'.encode()
        for count in (1,4):
            with self.subTest(attempted=count):
                code,result,calls,op,guard=self.main_fixture('restore',current,attempted=count)
                self.assertEqual(code,0);self.assertTrue(result['complete']);self.assertTrue(result['restored'])
                self.assertEqual(result['forwardingGuestBootId'],'489360fb-7d48-43e6-920d-a5036803542f')
                self.assertEqual(result['operationGuestBootId'],'51f912bb-ce71-4938-94bc-2640a187663d')
                self.assertEqual(calls,[['-w','5','-t','filter','-D','FORWARD',*h.rule(b,C)] for b in reversed(h.BRIDGES[:count])])
                self.assertEqual(len(result['journal']),count)
                self.assertTrue(all(r['commandComplete'] and r['verified'] for r in result['journal']))
                self.assertTrue(result['protectedFirewallUnchanged']);self.assertTrue(result['protectedNativeFirewallUnchanged'])
                self.assertEqual(h.own_rows(result['after']['filter'],C),[])
                self.assertTrue(result['sourceUnchanged']);self.assertTrue(result['ownedChildClosure']['stopped'])
                self.assertGreaterEqual(guard.call_count,count*3)
                self.assertTrue(all(c.args==(op.profile,9) for c in guard.call_args_list))
                self.assertGreaterEqual(op.vm.ownership.call_count,count*3)

    def test_restore_invalid_identity_uuid_and_closing_boot_drift_remain_failed(self):
        valid=b'bm-scale-s500\n51f912bb-ce71-4938-94bc-2640a187663d\n'
        for raw in (b'', b'other\n51f912bb-ce71-4938-94bc-2640a187663d\n',
                    b'bm-scale-s500\nwrong-boot\n',b'bm-scale-s500\n------------------------------------\n',valid+b'extra\n'):
            with self.subTest(opening=raw):
                code,result,calls,op,_=self.main_fixture('restore',raw)
                self.assertEqual(code,1);self.assertFalse(result['complete']);self.assertEqual(calls,[])
                self.assertEqual(result['journal'],[]);self.assertFalse(result['writeAttempted'])
                self.assertIn('guest identity/boot differs',result['error']);op.snapshot.assert_not_called()
        code,result,calls,_,_=self.main_fixture('restore',valid,b'bm-scale-s500\n489360fb-7d48-43e6-920d-a5036803542f\n')
        self.assertEqual(code,1);self.assertFalse(result['complete']);self.assertEqual(len(calls),4)
        self.assertTrue(all(r['verified'] for r in result['journal']))
        self.assertIn('guest identity/boot closing drift',result['error'])

    def test_observe_enable_changed_boot_and_restore_predecessor_source_refuse_zero_write(self):
        valid=b'bm-scale-s500\n51f912bb-ce71-4938-94bc-2640a187663d\n'
        for phase in ('observe','enable'):
            with self.subTest(phase=phase):
                code,result,calls,op,_=self.main_fixture(phase,valid)
                self.assertEqual(code,1);self.assertFalse(result['complete']);self.assertEqual(calls,[])
                self.assertEqual(result['journal'],[]);self.assertFalse(result['writeAttempted'])
                self.assertIn('guest identity/boot differs',result['error']);op.snapshot.assert_not_called()
        code,result,calls,_,_=self.main_fixture('restore',valid,proof_drift=True)
        self.assertEqual(code,1);self.assertFalse(result['complete']);self.assertEqual(calls,[])
        self.assertEqual(result['journal'],[]);self.assertIn('preceding source/creation proof differs',result['error'])

def candidate_fixture(variant='multi'):
    """Independent existing full topology fixture plus concrete creator records."""
    from test_topology_state import fixture as state_fixture
    from topology_state import inventory_proof,kernel_proof
    args=state_fixture(variant);plan,infos,sessions,assignments,bindings,ordinary,actual=args
    selected=inventory_proof(*args)
    rules=['0: from all lookup local','32766: from all lookup main','32767: from all lookup default']
    routes=[];ppp_links=[];vlans=['VLAN Dev name | VLAN ID','Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD']
    for pool in plan['pools']:vlans.append(pool['carrier']+' | '+pool['carrier'].split('.')[-1]+' | eth2')
    for lan in plan['lans']:vlans.append(lan['device']+' | '+str(lan['vlan'])+' | br-lan')
    for w in plan['ordinaryWans']:
        vlans.append(w['device']+' | '+w['device'].split('.')[-1]+' | eth2')
        routes.append(f'default via {w["gateway"]} dev {w["device"]} table {w["table"]} metric 1')
    for index,row in enumerate(sessions,100):
        name='pppoe-'+row['section'];address=row['ip'];table_id=row['table']
        ppp_links.append(f'{index}: {name}: <POINTOPOINT,UP> mtu 1492 link/ppp')
        rules += [f'10000: from {address} lookup {table_id}',f'20000: from all to {address} lookup {table_id}',
                  f'{90000+index}: from all iif lo lookup {table_id}']
        routes += [f'default via 10.64.0.1 dev {name} table {table_id} metric {table_id}',
                   f'local {address} dev {name} table local scope host src {address}']
    rules += [f'{c["pref"]}: from {c["ip"]} lookup {c["table"]}' for c in selected]
    raw={k:'\n'.join(v) for k,v in dict(rules=rules,routes=routes,links=ppp_links,vlans=vlans).items()}
    state=dict(boot='12345678-1234-1234-1234-123456789abc',infos=infos,sessions=sessions,assignments=assignments,
        bindings=bindings,ordinary=ordinary,clients=selected,kernel=kernel_proof(plan,sessions,selected,raw),state=raw,support={})
    links=[];ports={};markers={};namespaces={};tag='bm-rig-topology:host'
    def add(name,kind,master=None,**fields):
        row=dict(ifname=name,ifindex=len(links)+10,address='02:00:00:00:00:01',flags=['UP'],linkinfo=dict(info_kind=kind),**fields)
        if master:row['master']=master
        links.append(row);return row
    parents={name:copy.deepcopy(add(name,'bridge')) for name in ('bmr-lan','bmr-wan')}
    host=dict(prepared=True,restored=False,namespace=None,variant=variant,parents=parents,actions=[],candidateFirewallTag=tag)
    clients=dict(prepared=True,restored=False,clients=[],leaves={})
    by={r['ifname']:r for r in links}
    for lan in plan['lans']:
        bridge=add(lan['bridge'],'bridge',ifalias=tag);ports[lan['bridge']]=[lan['hostVlan']]
        vlan=add(lan['hostVlan'],'vlan',lan['bridge'],ifalias=tag,link='bmr-lan',link_index=parents['bmr-lan']['ifindex'])
        vlan['linkinfo']['info_data']={'id':lan['vlan']}
        for r,kind in ((bridge,'bridge'),(vlan,'vlan')):
            host['actions'].append(dict(kind='link',name=r['ifname'],linkKind=kind,state='created',ifindex=r['ifindex']))
        by.update({bridge['ifname']:bridge,vlan['ifname']:vlan})
    for w in plan['ordinaryWans']:
        row=add(w['hostDevice'],'vlan',link='bmr-wan',link_index=parents['bmr-wan']['ifindex'])
        row['linkinfo']['info_data']={'id':int(w['hostDevice'].split('.')[-1])}
        by[row['ifname']]=row
        host['actions'].append(dict(kind='address',name=row['ifname'],state='created',ifindex=row['ifindex'],address=w['gateway'],prefix=w['prefix']))
    for row in selected:
        lan=next(l for l in plan['lans'] if l['name']==row['lan'])
        ident=h.client_identity(row,h.ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix'])),lan)
        if ident['bridge'] not in clients['leaves']:
            leaf=add(ident['bridge'],'bridge');up=add(ident['uplink'],'veth',ident['rootBridge']);down=add(ident['downlink'],'veth',ident['bridge'])
            up['link_index']=down['ifindex'];down['link_index']=up['ifindex']
            ports[ident['rootBridge']].append(ident['uplink']);ports[ident['bridge']]=[ident['downlink']]
            clients['leaves'][ident['bridge']]={k:dict(name=r['ifname'],index=r['ifindex']) for k,r in (('bridge',leaf),('uplink',up),('downlink',down))}
            clients['leaves'][ident['bridge']]['rootBridge']=ident['rootBridge']
            markers[ident['bridge']]=dict(identity={k:ident[k] for k in ('bridge','uplink','downlink','rootBridge')},state='ready')
        outside=add(ident['veth'],'veth',ident['bridge'],link_index=2,link_netnsid=ident['index'])
        ports[ident['bridge']].append(ident['veth'])
        clients['clients'].append(dict(identity=row,state='ready',hostIndex=outside['ifindex'],clientIndex=2))
        markers[ident['namespace']]=dict(identity=ident,state='ready')
        namespaces[ident['namespace']]=dict(links=[dict(ifname='lo',ifindex=1),dict(ifname='eth0',ifindex=2,
            address=ident['mac'],flags=['UP'],linkinfo={'info_kind':'veth'},link_index=outside['ifindex'])],
            addresses=[dict(ifname='eth0',ifindex=2,addr_info=[dict(family='inet',local=ident['ip'],prefixlen=ident['prefix'])])],
            routes=[dict(dst='default',gateway=ident['gateway'],dev='eth0')],pids='')
    addresses=[dict(ifname=r['ifname'],ifindex=r['ifindex'],master=r.get('master'),addr_info=[dict(family='inet',local=w['gateway'],prefixlen=w['prefix'])
        for w in plan['ordinaryWans'] if w['hostDevice']==r['ifname']]) for r in links]
    return [plan,host,clients,state,links,addresses,ports,markers,namespaces]


def candidate_snapshot(core, owned=(), *, original=True):
    # Full retained ordered Docker/native fixture; the original four rules are
    # another nonce, and are therefore protected by the candidate transaction.
    body=FILTER_NATIVE_FIXTURE;native=native_fixture();insert=[];nft=[]
    for b in owned:
        insert.append('-A FORWARD '+' '.join(core.rule(b,C)));nft.append(native_own(b,3000+core.BRIDGES.index(b)))
    if original:
        for index,b in enumerate(h.BRIDGES):
            nonce='bm-rig-bridge-'+'b'*32
            insert.append('-A FORWARD '+' '.join(h.rule(b,nonce)))
            row=native_own(b,2000+index);row['rule']['comment']=nonce;nft.append(row)
    body=body.replace('-A FORWARD -j DOCKER-USER\n','\n'.join(insert)+'\n-A FORWARD -j DOCKER-USER\n')
    at=next(i for i,r in enumerate(native['nftables']) if r.get('rule',{}).get('family')=='ip' and r['rule'].get('table')=='filter' and r['rule'].get('chain')=='FORWARD')
    native['nftables'][at:at]=nft
    native=core.nft_state(h.json.dumps(native).encode());table_rows=core.filter_state(body.encode(),native)
    return dict(host={'boot':'fixed'},qemu={'pid':1},topology={'full':True},markerPins={'all':'fixed'},
        bridgeNetfilter={'global':'1'},filter=table_rows,nft=native,readLengths={label:100 for label,cap in core.SNAPSHOT_READS})


def candidate_operation(core,state):
    op=object.__new__(h.CandidateBridgeWindow);op.core=core;op.bridges=core.BRIDGES;op.comment=C
    op.report=dict(journal=[],opening={'ownedChildClosure':{'stopped':True},'complete':False})
    op.transaction=dict(journal=[],budgetPlans=[],complete=False);op.baseline=candidate_snapshot(core)
    op.save=Mock();op.guard=Mock();op.require_budget=Mock();op.census=Mock();op.current_state=Mock()
    op.begin=Mock();op.snapshot=Mock(side_effect=lambda:copy.deepcopy(state));op.finish=Mock()
    return op


class CandidateTopologyBridgeTests(unittest.TestCase):
    def test_exact_six_seven_plan_names_and_unshared_default_globals(self):
        from load_topology import topology
        original=h.BRIDGES
        for variant,count in [('multi',6),('mixed',7)]:
            core=h.candidate_core(topology(variant));self.assertEqual(len(core.BRIDGES),count)
            self.assertEqual(core.BRIDGES,h.candidate_bridges(topology(variant)))
            self.assertEqual(h.BRIDGES,original);self.assertIsNot(core,h)
            self.assertEqual(len(core.SNAPSHOT_READS),2*len(core.SELECTED_READS)+3)
            for bad in ['bmr-lan','bmr-tlan99','bmr-t*']:
                with self.subTest(variant=variant,bad=bad),self.assertRaises(ValueError):core.rule(bad,C)
        for variant in ['single','single-50','single-250','over-support']:
            with self.subTest(variant=variant),self.assertRaises(ValueError):h.candidate_bridges(topology(variant))
        bad=topology('multi');bad['lans'][0]['bridge']='bmr-foreign'
        with self.assertRaises(ValueError):h.candidate_bridges(bad)

    def test_full_independent_1000_client_and_kernel_creator_join_multi_mixed(self):
        for variant,count in [('multi',6),('mixed',7)]:
            data=candidate_fixture(variant);got=h.candidate_ownership(*data)
            self.assertEqual(len(got['namespaces']),1000);self.assertEqual(len(got['ports']),count)
            self.assertEqual(set(got['ports']),set(h.candidate_bridges(data[0])))
            self.assertEqual(sum(len(v) for v in got['ports'].values()),1000+8+len(data[0]['lans']))

    def test_host_alias_epoch_vlan_parent_and_creator_journal_refusals(self):
        data=candidate_fixture('mixed')
        changes=[lambda d:d[1].update(prepared=False),lambda d:d[1]['actions'][0].update(ifindex=99999),
            lambda d:d[1].update(candidateFirewallTag='bm-rig-topology:foreign'),
            lambda d:d[4][2].update(ifalias='foreign'),lambda d:d[4][3]['linkinfo']['info_data'].update(id=99),
            lambda d:d[4][3].update(link='bmr-wan'),lambda d:d[1]['parents']['bmr-lan'].update(ifindex=999),
            lambda d:d[1]['actions'][-1].update(address='192.0.2.99'),lambda d:d[1].update(namespace='bmr-toptest-00000000')]
        for i,change in enumerate(changes):
            bad=copy.deepcopy(data);change(bad)
            with self.subTest(case=i),self.assertRaises(ValueError):h.candidate_ownership(*bad)

    def test_all_ports_marker_ready_membership_and_link_kind_are_strict(self):
        data=candidate_fixture();first=data[3]['clients'][0];leaf=first['bridge'];ns=first['namespace']
        changes=[lambda d:d[6][leaf].append('foreign0'),lambda d:d[6][leaf].pop(),
            lambda d:d[7][ns].update(state='creating'),lambda d:d[7][ns]['identity'].update(ip='10.31.0.99'),
            lambda d:d[2]['clients'][0].update(state='intent'),lambda d:d[2]['clients'].pop(),
            lambda d:d[2]['leaves'][leaf]['uplink'].update(index=999),
            lambda d:next(r for r in d[4] if r['ifname']==first['veth']).update(master='bmr-tlan1'),
            lambda d:next(r for r in d[4] if r['ifname']==first['veth'])['linkinfo'].update(info_kind='tun')]
        for i,change in enumerate(changes):
            bad=copy.deepcopy(data);change(bad)
            with self.subTest(case=i),self.assertRaises(ValueError):h.candidate_ownership(*bad)

    def test_namespace_reciprocal_index_mac_address_route_and_process_refusals(self):
        data=candidate_fixture();ns=data[3]['clients'][0]['namespace']
        changes=[lambda x:x.update(pids='123'),lambda x:x['links'][1].update(address='02:00:00:00:00:99'),
            lambda x:x['links'][1].update(link_index=99999),lambda x:x['links'][1].update(ifindex=7),
            lambda x:x['addresses'][0]['addr_info'][0].update(local='10.31.0.99'),
            lambda x:x['addresses'][0].update(ifname='foreign0'),
            lambda x:x['routes'][0].update(gateway='10.31.0.99'),lambda x:x['routes'].append(x['routes'][0]),
            lambda x:x['links'].append(dict(ifname='foreign0',ifindex=3))]
        for i,change in enumerate(changes):
            bad=copy.deepcopy(data);change(bad[8][ns])
            with self.subTest(case=i),self.assertRaises(ValueError):h.candidate_ownership(*bad)

    def test_full_current_mapping_kernel_and_undeclared_plan_refuse(self):
        data=candidate_fixture()
        changes=[lambda d:d[3]['bindings'].pop(),lambda d:d[3]['sessions'][0].update(table=99999),
            lambda d:d[3]['state'].update(rules=d[3]['state']['rules']+'\n'+d[3]['state']['rules'].splitlines()[-1]),
            lambda d:d[3]['clients'][0].update(wanIp='192.0.2.99'),lambda d:d[3]['kernel'].update(complete=False),
            lambda d:d[0]['lans'][0]['clients'].pop()]
        for i,change in enumerate(changes):
            bad=copy.deepcopy(data);change(bad)
            with self.subTest(case=i),self.assertRaises(ValueError):h.candidate_ownership(*bad)

    def test_exact_opening_closing_selectors_include_every_client_address_and_ordinary_vlan(self):
        for variant in ('multi','mixed'):
            data=candidate_fixture(variant);op=object.__new__(h.CandidateBridgeWindow);op.plan=data[0]
            op.core=h.candidate_core(data[0]);op.bridges=op.core.BRIDGES;calls=[]
            def command(label,name,args,cap):
                calls.append((label,args,cap));source=data[5] if 'addr' in args else data[4]
                if args[-2]=='master':rows=[r for r in source if r.get('master')==args[-1]]
                else:rows=[r for r in source if r['ifname']==args[-1]]
                return h.json.dumps(rows).encode()
            op.command=command
            for closing in (False,True):
                links,addresses=op.links(closing)
                self.assertEqual(len(links),len(data[4]));self.assertEqual(len(addresses),len(data[5]))
            expected=[label for label,cap in op.core.SELECTED_READS]
            self.assertEqual([x[0] for x in calls],expected+[x+'-closing' for x in expected])
            self.assertTrue(all(cap<=2*1024**2 for label,args,cap in calls))
            if variant=='mixed':
                import sys
                with tempfile.TemporaryDirectory() as temporary:
                    reader=h.ReadCommands(pathlib.Path(temporary),seconds=5)
                    try:
                        with self.assertRaisesRegex(ValueError,'label/read bound'):
                            reader.read('00001-ordinary-link-bmr-wan.1801',[sys.executable,'-c',"print('unused')"],16384)
                        selected=[label for label,cap in op.core.SELECTED_READS if label.startswith('ordinary-')]
                        for index,label in enumerate((selected[0],selected[-1]),1):
                            actual=f'{index:05d}-'+label+'-closing'
                            self.assertEqual(reader.read(actual,[sys.executable,'-c',"print('bounded-selector-label')"],16384),b'bounded-selector-label\n')
                        self.assertEqual(len(reader.records),2)
                    finally:self.assertTrue(reader.close()['stopped'])
            op.command=lambda *args:h.json.dumps(data[4]).encode()
            with self.assertRaisesRegex(ValueError,'selector'):op.links()

    def test_full_native_graph_keeps_original_four_docker_policies_order_and_handles(self):
        from load_topology import topology
        core=h.candidate_core(topology('multi'));before=candidate_snapshot(core)
        after=candidate_snapshot(core,[core.BRIDGES[0]])
        self.assertEqual(core.protected(after['filter'],C),before['filter'])
        self.assertEqual(core.nft_protected(after['nft'],after['filter'],C),before['nft'])
        core.nft_mutation(before,after,C,core.BRIDGES[0],'insert')
        self.assertEqual(len(h.own_rows(before['filter'],'bm-rig-bridge-'+'b'*32)),4)
        for kind in ('docker','policy','handle','order'):
            bad=copy.deepcopy(after)
            if kind=='docker':next(r['rule'] for r in bad['nft'] if r.get('rule',{}).get('chain')=='DOCKER')['expr'][-1]={'drop':None}
            elif kind=='policy':next(r['chain'] for r in bad['nft'] if r.get('chain',{}).get('name')=='FORWARD')['policy']='accept'
            elif kind=='handle':next(r['rule'] for r in bad['nft'] if r.get('rule',{}).get('comment')=='bm-rig-bridge-'+'b'*32)['handle']+=99
            else:bad['nft'][-1],bad['nft'][-2]=bad['nft'][-2],bad['nft'][-1]
            with self.subTest(kind=kind),self.assertRaises(ValueError):core.nft_mutation(before,bad,C,core.BRIDGES[0],'insert')

    def test_foreign_equivalent_commentless_nonce_collision_and_opaque_ambiguity_refuse(self):
        from load_topology import topology
        core=h.candidate_core(topology('multi'));current=candidate_snapshot(core,[core.BRIDGES[0]])
        h.candidate_unambiguous(core,current,C)
        for kind in ('foreign','commentless','duplicate','wrong-output'):
            bad=copy.deepcopy(current);row=next(r for r in bad['filter'] if C in r)
            if kind=='foreign':
                row[row.index(C)]='bm-rig-bridge-'+'d'*32
                next(r['rule'] for r in bad['nft'] if r.get('rule',{}).get('comment')==C)['comment']='bm-rig-bridge-'+'d'*32
            elif kind=='commentless':del row[row.index('--comment')-2:row.index('--comment')+2]
            elif kind=='duplicate':bad['filter'].insert(-1,row[:])
            else:row[row.index('-o')+1]=core.BRIDGES[1]
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,'foreign same-expression' if kind=='foreign' else '.'):
                h.candidate_unambiguous(core,bad,C)
        moved=copy.deepcopy(current);owned=next(r for r in moved['filter'] if C in r)
        moved['filter'].remove(owned);moved['filter'].insert(-1,owned)
        with self.assertRaisesRegex(ValueError,'leading owned rule order'):h.candidate_unambiguous(core,moved,C)

    def test_attempt_is_durable_before_first_dispatch_and_failed_write_is_not_retried(self):
        from load_topology import topology
        core=h.candidate_core(topology('multi'));state=candidate_snapshot(core);op=candidate_operation(core,state)
        def command(*args):
            self.assertEqual(op.save.call_count,1);self.assertEqual(len(op.report['journal']),1)
            self.assertTrue(op.report['journal'][0]['attempted']);self.assertFalse(op.report['journal'][0]['commandComplete'])
            raise TimeoutError('first attempted insert failed')
        op.command=Mock(side_effect=command)
        with self.assertRaisesRegex(TimeoutError,'first attempted'):op.write('insert',core.BRIDGES[0])
        self.assertEqual(op.command.call_count,1);self.assertEqual(len(op.report['journal']),1)
        self.assertNotIn('verified',op.report['journal'][0]);op.guard.assert_called_once()

    def test_first_and_middle_partial_inserts_restore_reverse_attempt_prefix_before_links(self):
        from load_topology import topology
        core=h.candidate_core(topology('multi'))
        for failing in (0,2):
            installed=[];state=candidate_snapshot(core);op=candidate_operation(core,state);events=[]
            def snapshot():return candidate_snapshot(core,list(reversed(installed)))
            op.snapshot=Mock(side_effect=snapshot)
            def command(label,name,args,cap):
                b=args[args.index('-i')+1];events.append(('insert' if '-I' in args else 'delete',b))
                if '-I' in args:
                    installed.append(b)
                    if core.BRIDGES.index(b)==failing:raise TimeoutError('applied before failed acknowledgement')
                else:installed.remove(b)
                return b''
            op.command=Mock(side_effect=command)
            with self.assertRaises(TimeoutError):
                for b in core.BRIDGES:op.write('insert',b)
            self.assertEqual(len(op.report['journal']),failing+1)
            h.candidate_before_link_cleanup(op);events.extend([('clients','restore'),('host','restore')])
            self.assertEqual(installed,[]);self.assertTrue(op.report['restored'])
            self.assertFalse(op.report['complete'])
            self.assertEqual([b for action,b in events if action=='delete'],list(reversed(core.BRIDGES[:failing+1])))
            self.assertEqual(events[-2:],[('clients','restore'),('host','restore')])

    def test_protected_drift_and_unjournaled_owned_rule_stop_before_delete(self):
        from load_topology import topology
        core=h.candidate_core(topology('multi'));before=candidate_snapshot(core)
        for kind in ('policy','docker','identity','unattempted'):
            current=copy.deepcopy(before)
            if kind=='policy':current['filter'][1][2]='DROP'
            elif kind=='docker':current['filter'].insert(-1,['-A','DOCKER-USER','-j','DROP'])
            elif kind=='identity':current['topology']={'changed':True}
            else:current=candidate_snapshot(core,[core.BRIDGES[-1]])
            op=candidate_operation(core,current);op.command=Mock()
            if kind=='unattempted':
                op.report['journal']=[dict(action='insert',bridge=core.BRIDGES[0],attempted=True,argv=['-w','5','-t','filter','-I','FORWARD','1',*core.rule(core.BRIDGES[0],C)])]
                call=op.restore
            else:call=lambda:op.write('insert',core.BRIDGES[0])
            with self.subTest(kind=kind),self.assertRaises(ValueError):call()
            op.command.assert_not_called()

    def test_postwrite_missing_rule_or_changed_existing_native_handle_remain_failed(self):
        from load_topology import topology
        core=h.candidate_core(topology('multi'));before=candidate_snapshot(core)
        for kind in ('missing','handle'):
            after=candidate_snapshot(core,[] if kind=='missing' else [core.BRIDGES[0]])
            if kind=='handle':next(r['rule'] for r in after['nft'] if r.get('rule',{}).get('comment')=='bm-rig-bridge-'+'b'*32)['handle']+=100
            op=candidate_operation(core,before);op.snapshot=Mock(side_effect=[before,after]);op.command=Mock(return_value=b'')
            with self.subTest(kind=kind),self.assertRaises(ValueError):op.write('insert',core.BRIDGES[0])
            self.assertTrue(op.report['journal'][0]['commandComplete']);self.assertNotIn('verified',op.report['journal'][0])

    def test_six_seven_observed_projection_includes_full_census_state_guest_and_original_caps(self):
        from load_topology import topology
        from types import SimpleNamespace
        for variant in ('multi','mixed'):
            core=h.candidate_core(topology(variant));op=candidate_operation(core,candidate_snapshot(core))
            op.require_budget=h.CandidateBridgeWindow.require_budget.__get__(op)
            op.samples=[{label:100 for label,cap in core.SNAPSHOT_READS}];op.reader=SimpleNamespace(bytes=0,deadline=h.time.monotonic()+180)
            op.census_cost=100000;op.state_cost=200000;op.guest_cost=10000
            op.snapshot_seconds=.01;op.census_seconds=.02;op.state_seconds=.03;op.guest_seconds=.001
            op.require_budget(2*len(core.BRIDGES)+1,len(core.BRIDGES));plan=op.transaction['budgetPlans'][-1]
            self.assertTrue(plan['sufficient']);self.assertEqual(plan['closingNamespaceCalls'],4000)
            self.assertEqual(plan['remainingWrites'],len(core.BRIDGES));self.assertEqual(plan['capBytes'],32*1024**2)
            self.assertFalse(plan['futureGrowthGuaranteed'])
            for kind in ('used','namespace','state','time','missing-size','oversized-size'):
                old=(op.reader.bytes,op.census_cost,op.state_cost,op.reader.deadline,copy.deepcopy(op.samples))
                if kind=='used':op.reader.bytes=32*1024**2
                elif kind=='namespace':op.census_cost=32*1024**2
                elif kind=='state':op.state_cost=32*1024**2
                elif kind=='time':op.reader.deadline=h.time.monotonic()
                elif kind=='missing-size':op.samples[0].pop(next(iter(op.samples[0])))
                else:op.samples[0][core.SNAPSHOT_READS[0][0]]=core.SNAPSHOT_READS[0][1]+1
                with self.subTest(variant=variant,kind=kind),self.assertRaises(ValueError):op.require_budget(2*len(core.BRIDGES)+1,len(core.BRIDGES))
                op.reader.bytes,op.census_cost,op.state_cost,op.reader.deadline,op.samples=old
            # Real production enable path: reads fit, but all bounded remaining
            # writes do not. Refuse before any mutation journal or dispatch.
            from host_underlay import READ_SECONDS
            op.host={'boot':'fixed'};op.qemu={'pid':1};op.state={'boot':'fixture'}
            op.marker_pins={};op.netns_pins={};op.command=Mock()
            with patch.object(h.time,'monotonic',return_value=1000.0):
                op.reader.deadline=1000.0+len(core.BRIDGES)*(READ_SECONDS+1)-.5
                with self.subTest(variant=variant,kind='remaining-write-time'),self.assertRaisesRegex(ValueError,'observed read/time reserves insufficient before mutation'):
                    op.enable()
            refused=op.transaction['budgetPlans'][-1]
            self.assertLess(refused['projectedObservedReadSeconds'],refused['remainingSeconds'])
            self.assertEqual(refused['writeCommandSeconds'],READ_SECONDS)
            self.assertEqual(refused['writeChildWaitSeconds'],1)
            self.assertEqual(refused['writeSecondsReserved'],len(core.BRIDGES)*(READ_SECONDS+1))
            self.assertEqual(refused['projectedSeconds'],refused['projectedObservedReadSeconds']+refused['writeSecondsReserved'])
            self.assertGreater(refused['projectedSeconds'],refused['remainingSeconds'])
            self.assertFalse(refused['sufficient']);op.command.assert_not_called()
            self.assertEqual(op.report['journal'],[]);self.assertEqual(op.transaction['journal'],[])
            self.assertNotIn('applied',op.report);self.assertTrue(op.transaction['error'].startswith('ValueError:'))

    def test_real_pin_reader_detects_same_size_marker_journal_and_ACK_drift_each_guard(self):
        from types import SimpleNamespace
        from load_topology import topology
        data=candidate_fixture();plan=data[0];boot=data[3]['boot']
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary);files={}
            for name in ('profile','host','clients','marker','ack'):
                p=root/name;p.write_bytes(b'aaaa');files[name]=h.read_file(p,16384)[1]
            op=object.__new__(h.CandidateBridgeWindow);op.profile={'profilePath':files['profile']['path']};op.lease=4
            op.profile_pin=files['profile'];op.host_pin=files['host'];op.clients_pin=files['clients'];op.marker_pins={'one':files['marker']}
            op.proof_pins={'one':files['ack']};op.state_reader=SimpleNamespace(proofs={});op.proof_digest=h.digest({})
            op.netns_pins={};op.sources={'source':'sha'};op.host={'boot':'fixed'};op.qemu={'pid':1}
            op.external_guard=Mock();op.phase='opening';op.ordinal=0;op.plan=plan;op.state=data[3];op.providers=None
            op.guest_cost=0;op.guest_seconds=0
            class Reader:
                deadline=h.time.monotonic()+180;bytes=0;tools={}
                def tool(self,name):self.tools[name]={'provider':name};return '/fixture/'+name
            op.reader=Reader();proofs={};parts=[b'bm-scale-s500\n'+boot.encode()+b'\n100\n']
            for lan in plan['lans']:
                rows=[r for r in op.state['clients'] if r['lan']==lan['name']]
                ack=[dict(mac=r['mac'],ip=r['ip'],offer=r['ip'],state='bound',xid=i,leaseSeconds=43200,serverMac='02:00:00:00:00:01') for i,r in enumerate(rows)]
                proofs[lan['name']]=dict(complete=True,ssh='127.0.0.1:2222',requested=len(rows),acknowledged=len(rows),lan=lan['gateway']+'/'+str(lan['prefix']),guestBootId=boot,clients=ack)
                parts.append(('\nBM_LAN_'+lan['name']+'\n'+''.join('50000 '+r['mac']+' '+r['ip']+' x *\n' for r in rows)).encode())
            op.state_reader.proofs=proofs;op.proof_digest=h.digest(proofs)
            raw=b''.join(parts);op.vm=SimpleNamespace(report={'runs':[]},run=Mock(return_value=SimpleNamespace(returncode=0,stdout=raw,stderr=b'')))
            with patch.object(h,'verify_target_lock'),patch.object(h,'source_hashes',return_value=op.sources),patch.object(h,'host_identity',return_value=op.host),patch.object(h,'qemu_epoch',return_value=op.qemu):
                op.guard();self.assertEqual(op.vm.run.call_count,1)
                for name in files:
                    p=pathlib.Path(files[name]['path']);old=p.read_bytes();p.write_bytes(b'bbbb')
                    with self.subTest(name=name),self.assertRaisesRegex(ValueError,'drift'):op.guard()
                    p.write_bytes(old);files[name]=h.read_file(p,16384)[1]
                    if name=='profile':op.profile_pin=files[name]
                    elif name=='host':op.host_pin=files[name]
                    elif name=='clients':op.clients_pin=files[name]
                    elif name=='marker':op.marker_pins['one']=files[name]
                    else:op.proof_pins['one']=files[name]
                op.vm.run.return_value.stdout=raw.replace(b'50000 ',b'50 ')
                with self.assertRaisesRegex(ValueError,'MAC/IP pair is absent from the supplied active leases'):op.guard()
                op.vm.run.return_value.stdout=raw.replace(boot.encode(),b'00000000-0000-0000-0000-000000000000')
                with self.assertRaisesRegex(ValueError,'boot'):op.guard()
                op.vm.run.return_value.stdout=raw
                for field,function in [('source','source_hashes'),('host','host_identity'),('qemu','qemu_epoch')]:
                    with self.subTest(field=field),patch.object(h,function,return_value={'changed':True}),self.assertRaisesRegex(ValueError,'drift'):op.guard()
                old_tool=op.reader.tool
                def changed_provider(name):op.reader.tools[name]={'provider':'changed'};return '/fixture/'+name
                op.reader.tool=changed_provider
                with self.assertRaisesRegex(ValueError,'provider drift'):op.guard()
                op.reader.tool=old_tool;op.reader.tools={k:dict(v) for k,v in op.providers.items()}
                path=pathlib.Path(files['marker']['path']);path.unlink()
                with self.assertRaises((ValueError,OSError)):op.guard()
                path.symlink_to(root/'profile')
                with self.assertRaises((ValueError,OSError)):op.guard()
                op.reader.deadline=0
                with self.assertRaisesRegex(TimeoutError,'deadline'):op.guard()

    def test_census_uses_all_1000_namespaces_four_selectors_and_rechecks_physical_markers(self):
        from types import SimpleNamespace
        data=candidate_fixture();op=object.__new__(h.CandidateBridgeWindow)
        op.clients_journal=data[2];op.marker_pins={};op.netns_pins={};op.guard=Mock();op.transaction={}
        op.netns_stamp=lambda name:dict(path=name,ino=data[3]['clients'].index(next(r for r in data[3]['clients'] if r['namespace']==name))+1)
        calls=[]
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary);(root/'ownership.json').write_text('{}')
            for name,value in data[7].items():(root/(name+'.json')).write_text(h.json.dumps(value))
            op.client_owner=SimpleNamespace(directory=root,report=data[2])
            def command(label,tool,args,cap):
                name=args[-1] if args[:2]==['netns','pids'] else args[1]
                key='pids' if args[:2]==['netns','pids'] else ('links' if 'link' in args else 'addresses' if 'addr' in args else 'routes')
                calls.append((name,key,cap));value=data[8][name][key]
                return value.encode() if key=='pids' else h.json.dumps(value).encode()
            op.command=command
            op.census();self.assertEqual(len(calls),4000);self.assertEqual(len(op.namespaces),1000)
            self.assertTrue(all(c==16384 for n,k,c in calls));self.assertEqual(op.guard.call_count,2)
            first=next(iter(data[7]));(root/(first+'.json')).write_text('{}')
            with self.assertRaisesRegex(ValueError,'marker census drift'):op.census()
            (root/'unknown.json').write_text('{}')
            with self.assertRaisesRegex(ValueError,'directory'):op.census()

    def test_close_failure_or_primary_error_never_reports_success_or_masks_first_failure(self):
        from load_topology import topology
        from types import SimpleNamespace
        core=h.candidate_core(topology('multi'));op=candidate_operation(core,candidate_snapshot(core))
        op.sources={'a':'b'};op.reader=SimpleNamespace(tools={},records=[],close=lambda:{'stopped':False})
        op.transaction['complete']=True;op.finish=h.CandidateBridgeWindow.finish.__get__(op)
        with patch.object(h,'source_hashes',return_value=op.sources):op.finish()
        self.assertFalse(op.transaction['complete'])
        op.current_state=Mock(side_effect=RuntimeError('precise first refusal'))
        with patch.object(h,'source_hashes',return_value=op.sources),self.assertRaisesRegex(RuntimeError,'precise first refusal'):op.enable()
        self.assertIn('precise first refusal',op.transaction['error'])

    def test_restore_failure_blocks_clients_and_host_teardown_but_default_is_noop(self):
        events=[];window=Mock(report={'restored':False})
        window.restore.side_effect=lambda:events.append('firewall')
        with self.assertRaisesRegex(ValueError,'before link cleanup'):
            h.candidate_before_link_cleanup(window);events.extend(['clients','host'])
        self.assertEqual(events,['firewall'])
        window.restore.side_effect=ValueError('native protected drift')
        with self.assertRaisesRegex(ValueError,'protected drift'):h.candidate_before_link_cleanup(window)
        h.candidate_before_link_cleanup(None)
        window.report['restored']=True;window.restore.side_effect=lambda:events.append('firewall')
        h.candidate_before_link_cleanup(window);events.extend(['clients','host'])
        self.assertEqual(events[-3:],['firewall','clients','host'])

    def test_actual_topology_finally_branch_gates_both_link_owners_after_firewall(self):
        import ast
        tree=ast.parse(pathlib.Path(__file__).with_name('topology-window.py').read_bytes())
        mains=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_main']
        self.assertEqual(len(mains),1);main=mains[0]
        finals=[n.finalbody for n in ast.walk(main) if isinstance(n,ast.Try) and any(isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='candidate_links_safe' for t in x.targets) for x in n.finalbody)]
        self.assertEqual(len(finals),1);final=finals[0]
        start=next(i for i,n in enumerate(final) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='candidate_links_safe' for t in n.targets))
        body=ast.Module(body=final[start:start+4],type_ignores=[])
        for fail in (False,True):
            events=[]
            def restore():
                events.append('firewall')
                if fail:raise ValueError('actual restore refusal')
                window.report['restored']=True
            window=Mock(report={'restored':False});window.restore.side_effect=restore
            clients=Mock(report={});clients.restore.side_effect=lambda:events.append('clients')
            host=Mock();host.restore.side_effect=lambda:events.append('host')
            report={};scope=dict(candidate_firewall=window,clients=clients,host=host,report=report,vm=Mock(),CANDIDATE_FIREWALL={'candidate_before_link_cleanup':h.candidate_before_link_cleanup})
            exec(compile(ast.fix_missing_locations(body),'<actual-topology-finally>','exec'),scope)
            self.assertEqual(events,['firewall'] if fail else ['firewall','clients','host'])
            self.assertEqual(bool(report.get('candidateHostFirewallCleanupError')),fail)




# Retained CLOSED ip -d -j link rows from MULTIv4 segment62; no VM claims.
# All unrelated 1000-client/current-state rows below remain synthetic fixtures.
NATIVE_MULTI_LEAF_LINKS = h.json.loads(r'''[
  {
    "ifindex": 7547,
    "link": "bmr-t1u1",
    "ifname": "bmr-t1d1",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-t1l1",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "aa:51:dd:82:99:9a",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8001",
        "no": "0x1",
        "designated_port": 32769,
        "designated_cost": 0,
        "bridge_id": "8000.96:9:49:a6:71:80",
        "root_id": "8000.96:9:49:a6:71:80",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  },
  {
    "ifindex": 7850,
    "link": "bmr-t1u2",
    "ifname": "bmr-t1d2",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-t1l2",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "f2:79:77:2b:3f:e1",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8001",
        "no": "0x1",
        "designated_port": 32769,
        "designated_cost": 0,
        "bridge_id": "8000.9a:2e:3a:d:32:e5",
        "root_id": "8000.9a:2e:3a:d:32:e5",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  },
  {
    "ifindex": 7548,
    "link": "bmr-t1d1",
    "ifname": "bmr-t1u1",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-tlan1",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "5a:36:ca:33:4e:70",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8002",
        "no": "0x2",
        "designated_port": 32770,
        "designated_cost": 0,
        "bridge_id": "8000.f2:72:a5:13:80:4f",
        "root_id": "8000.f2:72:a5:13:80:4f",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  },
  {
    "ifindex": 7851,
    "link": "bmr-t1d2",
    "ifname": "bmr-t1u2",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-tlan1",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "12:b1:a0:93:b5:9b",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8003",
        "no": "0x3",
        "designated_port": 32771,
        "designated_cost": 0,
        "bridge_id": "8000.f2:72:a5:13:80:4f",
        "root_id": "8000.f2:72:a5:13:80:4f",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  },
  {
    "ifindex": 8053,
    "link": "bmr-t2u1",
    "ifname": "bmr-t2d1",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-t2l1",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "92:89:88:e2:31:7f",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8001",
        "no": "0x1",
        "designated_port": 32769,
        "designated_cost": 0,
        "bridge_id": "8000.9e:6f:b7:ec:76:13",
        "root_id": "8000.9e:6f:b7:ec:76:13",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  },
  {
    "ifindex": 8356,
    "link": "bmr-t2u2",
    "ifname": "bmr-t2d2",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-t2l2",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "c6:6d:cd:90:aa:b8",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8001",
        "no": "0x1",
        "designated_port": 32769,
        "designated_cost": 0,
        "bridge_id": "8000.f2:31:17:ab:1f:b5",
        "root_id": "8000.f2:31:17:ab:1f:b5",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  },
  {
    "ifindex": 8054,
    "link": "bmr-t2d1",
    "ifname": "bmr-t2u1",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-tlan2",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "32:48:4c:f5:e7:04",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8002",
        "no": "0x2",
        "designated_port": 32770,
        "designated_cost": 0,
        "bridge_id": "8000.5e:18:7e:35:64:1a",
        "root_id": "8000.5e:18:7e:35:64:1a",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  },
  {
    "ifindex": 8357,
    "link": "bmr-t2d2",
    "ifname": "bmr-t2u2",
    "flags": [
      "BROADCAST",
      "MULTICAST",
      "UP",
      "LOWER_UP"
    ],
    "mtu": 1500,
    "qdisc": "noqueue",
    "master": "bmr-tlan2",
    "operstate": "UP",
    "linkmode": "DEFAULT",
    "group": "default",
    "txqlen": 1000,
    "link_type": "ether",
    "address": "06:48:a0:6b:47:40",
    "broadcast": "ff:ff:ff:ff:ff:ff",
    "promiscuity": 1,
    "allmulti": 1,
    "min_mtu": 68,
    "max_mtu": 65535,
    "linkinfo": {
      "info_kind": "veth",
      "info_slave_kind": "bridge",
      "info_slave_data": {
        "state": "forwarding",
        "priority": 32,
        "cost": 2,
        "hairpin": false,
        "guard": false,
        "root_block": false,
        "fastleave": false,
        "learning": true,
        "flood": true,
        "id": "0x8003",
        "no": "0x3",
        "designated_port": 32771,
        "designated_cost": 0,
        "bridge_id": "8000.5e:18:7e:35:64:1a",
        "root_id": "8000.5e:18:7e:35:64:1a",
        "hold_timer": 0.0,
        "message_age_timer": 0.0,
        "forward_delay_timer": 0.0,
        "topology_change_ack": 0,
        "config_pending": 0,
        "proxy_arp": false,
        "proxy_arp_wifi": false,
        "multicast_router": 1,
        "mcast_flood": true,
        "bcast_flood": true,
        "mcast_to_unicast": false,
        "neigh_suppress": false,
        "group_fwd_mask": "0",
        "group_fwd_mask_str": "0x0",
        "vlan_tunnel": false,
        "isolated": false,
        "locked": false
      }
    },
    "inet6_addr_gen_mode": "none",
    "num_tx_queues": 28,
    "num_rx_queues": 28,
    "gso_max_size": 65536,
    "gso_max_segs": 65535,
    "tso_max_size": 524280,
    "tso_max_segs": 65535,
    "gro_max_size": 65536
  }
]''')


class CandidateLeafPeerRepresentationTests(unittest.TestCase):
    def native_fixture(self, variant):
        data = candidate_fixture(variant)
        by = {row['ifname']: row for row in data[4]}
        selected = {leaf[key]['name'] for leaf in data[2]['leaves'].values() for key in ('uplink','downlink')}
        retained_names = {row['ifname'] for row in NATIVE_MULTI_LEAF_LINKS}
        # MIXED third-LAN endpoints remain synthetic; retained MULTI names are overlaid only when owned.
        self.assertEqual(selected & retained_names, retained_names & set(by))
        for retained in NATIVE_MULTI_LEAF_LINKS:
            if retained['ifname'] not in selected: continue
            row = by[retained['ifname']]
            row.clear(); row.update(copy.deepcopy(retained))
        for leaf in data[2]['leaves'].values():
            for key in ('uplink', 'downlink'):
                leaf[key]['index'] = by[leaf[key]['name']]['ifindex']
        for row in data[5]:
            row['ifindex'] = by[row['ifname']]['ifindex']
        return data

    def test_retained_native_name_only_pairs_join_full_creator_state_multi_mixed(self):
        self.assertEqual(len(NATIVE_MULTI_LEAF_LINKS), 8)
        expected = {'bmr-t1u1':7548,'bmr-t1d1':7547,'bmr-t1u2':7851,'bmr-t1d2':7850,
                    'bmr-t2u1':8054,'bmr-t2d1':8053,'bmr-t2u2':8357,'bmr-t2d2':8356}
        self.assertEqual({r['ifname']:r['ifindex'] for r in NATIVE_MULTI_LEAF_LINKS}, expected)
        for variant in ('multi', 'mixed'):
            with self.subTest(variant=variant):
                data = self.native_fixture(variant)
                got = h.candidate_ownership(*data)
                self.assertEqual(len(got['namespaces']), 1000)
                self.assertEqual(set(got['ports']), set(h.candidate_bridges(data[0])))
                for leaf in data[2]['leaves'].values():
                    up,down = (got['links'][leaf[k]['name']] for k in ('uplink','downlink'))
                    if up['ifname'] in {r['ifname'] for r in NATIVE_MULTI_LEAF_LINKS}:
                        self.assertEqual((up['link'],down['link']), (down['ifname'],up['ifname']))
                        self.assertIsNone(up['link_index']); self.assertIsNone(down['link_index'])
                    else:
                        self.assertEqual(variant, 'mixed')
                        self.assertEqual((up['link_index'],down['link_index']), (down['ifindex'],up['ifindex']))
                    self.assertEqual((up['ifindex'],down['ifindex']), (leaf['uplink']['index'],leaf['downlink']['index']))

    def test_name_index_and_consistent_dual_representation_preserve_full_join(self):
        for variant in ('multi','mixed'):
            for representation in ('name','index','both'):
                with self.subTest(variant=variant,representation=representation):
                    data = self.native_fixture(variant); by = {r['ifname']:r for r in data[4]}
                    for leaf in data[2]['leaves'].values():
                        up,down = (by[leaf[k]['name']] for k in ('uplink','downlink'))
                        for endpoint,peer in ((up,down),(down,up)):
                            endpoint['link'] = peer['ifname']
                            if representation != 'name': endpoint['link_index'] = peer['ifindex']
                            else: endpoint.pop('link_index', None)
                            if representation == 'index': del endpoint['link']
                    got = h.candidate_ownership(*data)
                    self.assertEqual(len(got['namespaces']),1000)

    def test_missing_conflicting_untyped_cross_namespace_and_wrong_kind_refuse(self):
        cases = ('missing','wrong-name','name-int','wrong-index','index-bool','index-float',
                 'dual-wrong-name','dual-wrong-index','cross-namespace','wrong-kind','one-sided-wrong-name')
        for variant in ('multi','mixed'):
            for case in cases:
                with self.subTest(variant=variant,case=case):
                    data = self.native_fixture(variant); by = {r['ifname']:r for r in data[4]}
                    up,down = by['bmr-t1u1'],by['bmr-t1d1']
                    if case == 'missing': del up['link']
                    elif case == 'wrong-name': up['link'] = 'bmr-foreign'
                    elif case == 'name-int': up['link'] = down['ifindex']
                    elif case == 'wrong-index': del up['link']; up['link_index'] = down['ifindex']+1
                    elif case == 'index-bool': del up['link']; up['link_index'] = True
                    elif case == 'index-float': del up['link']; up['link_index'] = float(down['ifindex'])
                    elif case == 'dual-wrong-name': up.update(link='bmr-foreign',link_index=down['ifindex'])
                    elif case == 'dual-wrong-index': up['link_index'] = down['ifindex']+1
                    elif case == 'cross-namespace': up['link_netnsid'] = 0
                    elif case == 'wrong-kind': up['linkinfo']['info_kind'] = 'tun'
                    elif case == 'one-sided-wrong-name': down['link'] = 'bmr-foreign'
                    with self.assertRaisesRegex(ValueError,'candidate bridge (same-namespace reciprocal leaf|port master) differs'):
                        h.candidate_ownership(*data)

class ReferenceBridgeWindowTests(unittest.TestCase):
    BOOT = '489360fb-7d48-43e6-920d-a5036803542f'

    @contextlib.contextmanager
    def window(self, *, fail_insert=None, closed=True, source_drift=False, guest_boot=None):
        """Real guards/write/journal/CAS; only native inventories and writes fake."""
        operation_class = h.Operation
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
            root = pathlib.Path(folder)
            profile_path = root/'profile.json'; profile_path.write_text('{}')
            profile = dict(profilePath=str(profile_path), rigRoot=str(root))
            state = context()
            state['bridgeNetfilter'] = dict(bridgeNF='1', **{bridge:'0' for bridge in h.BRIDGES})
            state['filterSummary'] = h.filter_summary(state['filter'])
            selected = fixture()[-1]
            forwarding = dict(task='TCP/UDP fixture preparation', prepared=True, complete=True,
                existingClientsOnly=True, trafficAttempted=False, sourceClosingEqual=True,
                preparedClients=1000, results=[], observed=[], errors=[], selected=selected,
                vm='bm-scale-s500', ssh='127.0.0.1:2222', clients=1000, guestBootId=self.BOOT,
                namespaceInventory=str(root/'work/transport-clients'),
                hostNeighbors=dict(complete=True,before=dict(boot='boot'),after=dict(boot='boot')),
                sourceSha256={name:h.hashlib.sha256((h.RIG/name).read_bytes()).hexdigest() for name in
                    ['transport-vm.py','transport_clients.py','transport_client.py','dhcp_wire.py',
                     'peer_state.py','resource_limits.py','observe.py','elapsed_clock.py','host_neighbors.py']})
            proof = root/'preparation.json'; proof.write_text(h.json.dumps(forwarding))
            profile_pin = h.read_file(profile_path, 16384)[1]
            operations, events = [], []
            clock = [100.0]
            def factory(current_profile, out, report, value, pin, lease):
                self.assertIs(current_profile,profile); self.assertEqual(lease,9)
                op=object.__new__(operation_class)
                op.profile,op.out,op.report,op.forwarding,op.forwarding_pin,op.lease=profile,pathlib.Path(out),report,value,pin,lease
                op.sources={'drift':'x'} if source_drift and operations else {}
                op.profile_pin,op.host,op.qemu=profile_pin,state['host'],state['qemu']
                op.reader=Mock(bytes=0,deadline=clock[0]+180,records=[],tools={})
                op.reader.close.return_value=dict(stopped=closed,pendingChildPid=None if closed else 123)
                op.samples=[];op.vm=Mock()
                op.vm.run.return_value=Mock(stdout=('bm-scale-s500\n'+(guest_boot or self.BOOT)+'\n').encode())
                def snapshot():
                    op.guard()
                    value=snapshot_fixture(state)
                    op.samples.append(value['readLengths'])
                    return value
                op.snapshot=Mock(side_effect=snapshot)
                def command(label, name, args, cap=4096):
                    self.assertEqual(name,'iptables'); self.assertEqual(cap,4096)
                    bridge=args[args.index('-i')+1]
                    saved=h.json.loads((op.out/'result.json').read_text())
                    self.assertTrue(saved['journal'][-1]['attempted'])
                    self.assertFalse(saved['journal'][-1]['commandComplete'])
                    events.append((args[4],bridge))
                    if args[4]=='-I' and bridge==fail_insert:raise ValueError('fixture command failed before mutation')
                    row=['-A','FORWARD',*h.rule(bridge,C)]
                    if args[4]=='-I':
                        index=next(i for i,r in enumerate(state['filter']) if r[:2]==['-A','FORWARD'])
                        state['filter'].insert(index,row)
                    else:state['filter'].remove(row)
                    return b''
                op.command=Mock(side_effect=command)
                operations.append(op)
                return op
            for name,value in [('Operation',factory),('scale_profile',Mock()),
                ('verify_target_lock',Mock()),('source_hashes',lambda:{}),
                ('host_identity',lambda:copy.deepcopy(state['host'])),
                ('qemu_epoch',lambda p:copy.deepcopy(state['qemu']))]:
                stack.enter_context(patch.object(h,name,value))
            stack.enter_context(patch.object(h.os,'geteuid',return_value=0,create=True))
            stack.enter_context(patch.object(h.time,'monotonic',side_effect=lambda:clock[0]))
            stack.enter_context(patch.object(h.secrets,'token_hex',return_value='a'*32))
            nested=stack.enter_context(patch.object(h,'target_lock'))
            guard=Mock()
            window=h.ReferenceBridgeWindow(profile,root/'reference',proof,9,guard,
                approved=True,deadline=2465.0,whole_deadline=7300.0)
            yield window,events,state,operations,clock,guard
            nested.assert_not_called()
            self.assertTrue(all(call.args==(profile,9) for call in h.verify_target_lock.call_args_list))

    def test_enable_real_journal_and_original_reverse_inverse_under_held_lease(self):
        with self.window() as (window,events,state,ops,clock,guard):
            before=copy.deepcopy(state['filter'])
            window.enable()
            self.assertEqual(events,[('-I',b) for b in h.BRIDGES])
            self.assertEqual(window.oracle_timeout(),1800)
            window.restore(oracle_closed=True)
            self.assertEqual(events,[('-I',b) for b in h.BRIDGES]+[('-D',b) for b in reversed(h.BRIDGES)])
            self.assertEqual(state['filter'],before)
            self.assertTrue(window.report['restored']);self.assertTrue(window.report['complete'])
            self.assertEqual([row['bridge'] for row in window.report['enable']['journal']],list(h.BRIDGES))
            self.assertTrue(all(op.report['sourceUnchanged'] and op.report['executableProvidersUnchanged'] for op in ops))
            self.assertTrue(all(op.reader.deadline<=280 for op in ops))
            self.assertGreater(guard.call_count,2)

    def test_partial_enable_keeps_failed_attempt_and_restores_only_attempted_prefix(self):
        with self.window(fail_insert=h.BRIDGES[1]) as (window,events,state,*_):
            original=copy.deepcopy(state['filter'])
            with self.assertRaisesRegex(ValueError,'fixture command failed'):window.enable()
            self.assertEqual(len(window.report['enable']['journal']),2)
            self.assertFalse(window.report['enable']['complete'])
            self.assertFalse(window.report['enable']['journal'][1]['commandComplete'])
            window.restore(oracle_closed=True)
            self.assertEqual(state['filter'],original)
            self.assertEqual(events,[('-I',h.BRIDGES[0]),('-I',h.BRIDGES[1]),('-D',h.BRIDGES[0])])
            self.assertTrue(window.report['restored']);self.assertFalse(window.report['complete'])

    def test_no_permit_needed_still_qualifies_post_oracle_boot_and_firewall(self):
        for drift in (None,'boot','firewall'):
            with self.subTest(drift=drift),self.window() as (window,events,state,ops,*_):
                state['bridgeNetfilter']['bridgeNF']='0'
                window.enable()
                self.assertFalse(window.report['enable']['needsTemporaryRules'])
                self.assertEqual(events,[])
                if drift=='boot':
                    original=h.ReferenceBridgeWindow._guest
                    def changed_guest(current,op):
                        if op.report['phase']=='restore':
                            op.vm.run.return_value.stdout=b'bm-scale-s500\n51f912bb-ce71-4938-94bc-2640a187663d\n'
                        return original(current,op)
                    manager=patch.object(h.ReferenceBridgeWindow,'_guest',changed_guest)
                else:
                    manager=contextlib.nullcontext()
                if drift=='firewall':state['filter'].insert(-1,['-A','FORWARD','-j','DROP'])
                with manager:
                    if drift:
                        with self.assertRaises(ValueError):window.restore(oracle_closed=True)
                        self.assertFalse(window.report['restored'])
                    else:
                        window.restore(oracle_closed=True)
                        self.assertTrue(window.report['restored']);self.assertTrue(window.report['complete'])
                self.assertEqual(events,[])
                self.assertEqual(len(ops),2)
                self.assertTrue(all(op.reader.close.called for op in ops))

    def test_unknown_oracle_or_host_child_closure_never_dispatches_inverse(self):
        for host_closed in (False,True):
            with self.subTest(host_closed=host_closed),self.window(closed=host_closed) as (window,events,*_):
                if host_closed:window.enable()
                else:
                    with self.assertRaisesRegex(ValueError,'closure incomplete'):window.enable()
                with self.assertRaisesRegex(ValueError,'child closure unknown'):
                    window.restore(oracle_closed=not host_closed)
                self.assertEqual(events,[('-I',b) for b in h.BRIDGES])
                self.assertFalse(window.report['restored']);self.assertTrue(window.report['cleanupPending'])

    def test_stale_guest_or_phase_source_drift_refuses_before_its_first_write(self):
        with self.window(guest_boot='51f912bb-ce71-4938-94bc-2640a187663d') as (window,events,*_):
            with self.assertRaisesRegex(ValueError,'current guest boot'):window.enable()
            self.assertEqual(events,[])
            window.restore(oracle_closed=True)
            self.assertTrue(window.report['restored']);self.assertFalse(window.report['complete'])
        with self.window(source_drift=True) as (window,events,*_):
            window.enable()
            with self.assertRaisesRegex(ValueError,'phase drift'):window.restore(oracle_closed=True)
            self.assertEqual(events,[('-I',b) for b in h.BRIDGES])
            self.assertFalse(window.report['restored'])

    def test_deadline_authority_and_inverse_reserve_are_not_late_relative_clocks(self):
        with patch.object(h.time,'monotonic',return_value=100):
            self.assertEqual(h.reference_deadline(7300),2465)
            for value in (None,True,float('nan'),float('inf'),7301,2464):
                with self.subTest(value=value),self.assertRaises(ValueError):h.reference_deadline(value)
        with self.window() as (window,events,state,ops,clock,guard):
            clock[0]=281.0
            with self.assertRaisesRegex(TimeoutError,'reserve unavailable'):window.enable()
            self.assertEqual(events,[])
        with self.window() as (window,events,state,ops,clock,guard):
            window.enable()
            op=ops[0];op.reader.deadline=104.0
            window._guest(op)
            self.assertEqual(op.vm.run.call_args.kwargs['timeout'],4.0)
            calls=op.vm.run.call_count;clock[0]=104.0
            with self.assertRaisesRegex(TimeoutError,'guest identity phase deadline'):window._guest(op)
            self.assertEqual(op.vm.run.call_count,calls)
        with self.window() as (window,events,state,ops,clock,guard):
            window.enable();clock[0]=2261.0
            with self.assertRaisesRegex(TimeoutError,'reserve unavailable'):window.restore(oracle_closed=True)
            self.assertEqual(events,[('-I',b) for b in h.BRIDGES])
            self.assertFalse(window.report['restored'])


if __name__ == '__main__': unittest.main()
