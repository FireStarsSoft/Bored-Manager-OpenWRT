"""Complete topology/kernel fixtures; fake transport never replaces the oracle."""
import copy
import hashlib
import ipaddress
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

from rig_runner import save_json
from load_topology import topology
from test_topology_state import fixture
from topology_state import TopologyState, inventory_proof, kernel_proof
from topology_sticky import CONFIG_PATHS, CONFIG_READ, current_choices, same_phase, ordinary_stable

BOOT = '12345678-1234-1234-1234-123456789abc'


def complete_fixture(variant):
    args = fixture(variant); plan, infos, sessions, assignments, bindings, ordinary, clients = args
    for index, row in enumerate(sessions, 1):
        row.update(mac=f'02:aa:00:00:{index//256:02x}:{index%256:02x}', uptime=100, rxBps=0, txBps=0)
    for rows in assignments.values():
        for row in rows: row['assignedAt'] = 1700000000
    for row in ordinary.values(): row['uptime'] = 100
    selected = inventory_proof(*args)
    rules = ['0: from all lookup local', '32766: from all lookup main', '32767: from all lookup default',
        '41000: from 192.0.2.1 lookup 62000']
    routes = ['198.51.100.0/24 dev foreign0 table 62000 scope link']
    links = ['2: foreign0: <BROADCAST,UP> mtu 1500 link/ether 02:00:00:00:00:02']
    vlans = ['VLAN Dev name | VLAN ID', 'Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD']
    for pool in plan['pools']: vlans.append(f'{pool["carrier"]} | {pool["carrier"].split(".")[-1]} | eth2')
    for lan in plan['lans']: vlans.append(f'{lan["device"]} | {lan["vlan"]} | br-lan')
    for wan in plan['ordinaryWans']:
        vlans.append(f'{wan["device"]} | {wan["device"].split(".")[-1]} | eth2')
        routes.append(f'default via {wan["gateway"]} dev {wan["device"]} table {wan["table"]}')
    for index, row in enumerate(sessions, 100):
        name = 'pppoe-'+row['section']; address, table = row['ip'], row['table']
        links.append(f'{index}: {name}: <POINTOPOINT,UP> mtu 1492 link/ppp')
        rules += [f'10000: from {address} lookup {table}', f'20000: from all to {address} lookup {table}',
                  f'{90000+index}: from all iif lo lookup {table}']
        routes += [f'default via 10.64.0.1 dev {name} table {table}',
                   f'local {address} dev {name} table local scope host src {address}']
    rules += [f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}' for row in selected]
    raw = {k: '\n'.join(v) for k, v in dict(rules=rules, routes=routes, links=links, vlans=vlans).items()}
    state = dict(boot=BOOT, infos=infos, sessions=sessions, assignments=assignments, bindings=bindings,
                 ordinary=ordinary, clients=selected, state=raw, kernel=kernel_proof(plan, sessions, selected, raw))
    caches = {name: json.dumps(dict(schema=1, sticky={row['mac']: row['wan'] for row in rows},
        assignedAt={row['mac']: row['assignedAt'] for row in rows}, held={})).encode() for name, rows in assignments.items()}
    proofs = {}
    for lan in plan['lans']:
        if not lan['dhcpClients']: continue
        rows = assignments[lan['instance']]
        proofs[lan['name']] = dict(complete=True, ssh='127.0.0.1:2222', requested=len(rows), acknowledged=len(rows),
            lan=str(ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix']))), guestBootId=BOOT,
            clients=[dict(mac=row['mac'], ip=row['ip'], offer=row['ip'], state='bound', xid=i,
                leaseSeconds=3600, serverMac='02:00:00:00:00:01') for i, row in enumerate(rows)])
    return plan, state, caches, proofs


CAPTURED_ORDINARY = json.loads(r'''{
  "after": {
    "rn0001": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1801",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24001,
      "ipv4-address": [
        {
          "address": "10.90.1.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1801",
      "metric": 24001,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.1.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 551
    },
    "rn0002": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1802",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24002,
      "ipv4-address": [
        {
          "address": "10.90.2.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1802",
      "metric": 24002,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.2.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 552
    },
    "rn0003": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1803",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24003,
      "ipv4-address": [
        {
          "address": "10.90.3.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1803",
      "metric": 24003,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.3.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 552
    },
    "rn0004": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1804",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24004,
      "ipv4-address": [
        {
          "address": "10.90.4.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1804",
      "metric": 24004,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.4.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 553
    },
    "rn0005": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1805",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24005,
      "ipv4-address": [
        {
          "address": "10.90.5.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1805",
      "metric": 24005,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.5.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 553
    },
    "rn0006": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1806",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24006,
      "ipv4-address": [
        {
          "address": "10.90.6.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1806",
      "metric": 24006,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.6.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 553
    },
    "rn0007": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1807",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24007,
      "ipv4-address": [
        {
          "address": "10.90.7.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1807",
      "metric": 24007,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.7.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 554
    },
    "rn0008": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1808",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24008,
      "ipv4-address": [
        {
          "address": "10.90.8.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1808",
      "metric": 24008,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.8.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 554
    },
    "rn0009": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1809",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24009,
      "ipv4-address": [
        {
          "address": "10.90.9.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1809",
      "metric": 24009,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.9.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 554
    },
    "rn0010": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1810",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24010,
      "ipv4-address": [
        {
          "address": "10.90.10.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1810",
      "metric": 24010,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.10.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 555
    },
    "rn0011": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1811",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24011,
      "ipv4-address": [
        {
          "address": "10.90.11.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1811",
      "metric": 24011,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.11.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 555
    },
    "rn0012": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1812",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24012,
      "ipv4-address": [
        {
          "address": "10.90.12.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1812",
      "metric": 24012,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.12.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 555
    },
    "rn0013": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1813",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24013,
      "ipv4-address": [
        {
          "address": "10.90.13.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1813",
      "metric": 24013,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.13.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 556
    },
    "rn0014": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1814",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24014,
      "ipv4-address": [
        {
          "address": "10.90.14.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1814",
      "metric": 24014,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.14.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 556
    },
    "rn0015": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1815",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24015,
      "ipv4-address": [
        {
          "address": "10.90.15.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1815",
      "metric": 24015,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.15.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 556
    },
    "rn0016": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1816",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24016,
      "ipv4-address": [
        {
          "address": "10.90.16.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1816",
      "metric": 24016,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.16.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 557
    },
    "rn0017": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1817",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24017,
      "ipv4-address": [
        {
          "address": "10.90.17.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1817",
      "metric": 24017,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.17.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 557
    },
    "rn0018": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1818",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24018,
      "ipv4-address": [
        {
          "address": "10.90.18.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1818",
      "metric": 24018,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.18.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 557
    },
    "rn0019": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1819",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24019,
      "ipv4-address": [
        {
          "address": "10.90.19.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1819",
      "metric": 24019,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.19.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 558
    },
    "rn0020": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1820",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24020,
      "ipv4-address": [
        {
          "address": "10.90.20.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1820",
      "metric": 24020,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.20.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 558
    }
  },
  "before": {
    "rn0001": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1801",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24001,
      "ipv4-address": [
        {
          "address": "10.90.1.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1801",
      "metric": 24001,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.1.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 489
    },
    "rn0002": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1802",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24002,
      "ipv4-address": [
        {
          "address": "10.90.2.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1802",
      "metric": 24002,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.2.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 489
    },
    "rn0003": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1803",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24003,
      "ipv4-address": [
        {
          "address": "10.90.3.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1803",
      "metric": 24003,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.3.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 489
    },
    "rn0004": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1804",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24004,
      "ipv4-address": [
        {
          "address": "10.90.4.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1804",
      "metric": 24004,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.4.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 489
    },
    "rn0005": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1805",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24005,
      "ipv4-address": [
        {
          "address": "10.90.5.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1805",
      "metric": 24005,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.5.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 489
    },
    "rn0006": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1806",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24006,
      "ipv4-address": [
        {
          "address": "10.90.6.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1806",
      "metric": 24006,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.6.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 490
    },
    "rn0007": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1807",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24007,
      "ipv4-address": [
        {
          "address": "10.90.7.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1807",
      "metric": 24007,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.7.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 490
    },
    "rn0008": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1808",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24008,
      "ipv4-address": [
        {
          "address": "10.90.8.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1808",
      "metric": 24008,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.8.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 490
    },
    "rn0009": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1809",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24009,
      "ipv4-address": [
        {
          "address": "10.90.9.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1809",
      "metric": 24009,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.9.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 490
    },
    "rn0010": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1810",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24010,
      "ipv4-address": [
        {
          "address": "10.90.10.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1810",
      "metric": 24010,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.10.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 490
    },
    "rn0011": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1811",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24011,
      "ipv4-address": [
        {
          "address": "10.90.11.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1811",
      "metric": 24011,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.11.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 490
    },
    "rn0012": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1812",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24012,
      "ipv4-address": [
        {
          "address": "10.90.12.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1812",
      "metric": 24012,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.12.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 491
    },
    "rn0013": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1813",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24013,
      "ipv4-address": [
        {
          "address": "10.90.13.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1813",
      "metric": 24013,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.13.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 491
    },
    "rn0014": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1814",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24014,
      "ipv4-address": [
        {
          "address": "10.90.14.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1814",
      "metric": 24014,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.14.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 491
    },
    "rn0015": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1815",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24015,
      "ipv4-address": [
        {
          "address": "10.90.15.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1815",
      "metric": 24015,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.15.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 491
    },
    "rn0016": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1816",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24016,
      "ipv4-address": [
        {
          "address": "10.90.16.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1816",
      "metric": 24016,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.16.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 491
    },
    "rn0017": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1817",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24017,
      "ipv4-address": [
        {
          "address": "10.90.17.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1817",
      "metric": 24017,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.17.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 492
    },
    "rn0018": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1818",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24018,
      "ipv4-address": [
        {
          "address": "10.90.18.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1818",
      "metric": 24018,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.18.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 492
    },
    "rn0019": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1819",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24019,
      "ipv4-address": [
        {
          "address": "10.90.19.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1819",
      "metric": 24019,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.19.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 492
    },
    "rn0020": {
      "autostart": true,
      "available": true,
      "data": {},
      "delegation": true,
      "device": "eth2.1820",
      "dns-search": [],
      "dns-server": [],
      "dns_metric": 0,
      "dynamic": false,
      "inactive": {
        "dns-search": [],
        "dns-server": [],
        "ipv4-address": [],
        "ipv6-address": [],
        "neighbors": [],
        "route": []
      },
      "ip4table": 24020,
      "ipv4-address": [
        {
          "address": "10.90.20.2",
          "mask": 30
        }
      ],
      "ipv6-address": [],
      "ipv6-prefix": [],
      "ipv6-prefix-assignment": [],
      "l3_device": "eth2.1820",
      "metric": 24020,
      "neighbors": [],
      "pending": false,
      "proto": "static",
      "route": [
        {
          "mask": 0,
          "nexthop": "10.90.20.1",
          "source": "0.0.0.0/0",
          "target": "0.0.0.0"
        }
      ],
      "up": true,
      "updated": [
        "addresses",
        "routes"
      ],
      "uptime": 492
    }
  }
}''')


class TopologyStickyProofTests(unittest.TestCase):
    def test_captured_twenty_ordinary_wans_allow_only_typed_monotonic_uptime(self):
        before,after=copy.deepcopy(CAPTURED_ORDINARY['before']),copy.deepcopy(CAPTURED_ORDINARY['after'])
        self.assertEqual(set(before),{f'rn{i:04d}' for i in range(1,21)})
        for name in before:
            self.assertGreater(after[name]['uptime'],before[name]['uptime'])
            self.assertEqual({k:v for k,v in before[name].items() if k!='uptime'},
                             {k:v for k,v in after[name].items() if k!='uptime'})
        self.assertTrue(ordinary_stable(before,after))
        plan,state,_,_=complete_fixture('mixed');closing=copy.deepcopy(state)
        for row in closing['ordinary'].values():row['uptime']+=1
        self.assertTrue(same_phase(plan,state,closing)['complete'])

    def test_captured_last_ordinary_wan_missing_malformed_decreased_age_and_identity_refuse(self):
        original=CAPTURED_ORDINARY['before'];current=CAPTURED_ORDINARY['after'];name='rn0020'
        for fault in ('missing-before','missing-after','bool','float','string','null','negative','decrease',
                      'device','address','up','extra-field','missing-wan','foreign-wan'):
            before,after=copy.deepcopy(original),copy.deepcopy(current)
            if fault=='missing-before':before[name].pop('uptime')
            elif fault=='missing-after':after[name].pop('uptime')
            elif fault in ('bool','float','string','null','negative'):
                after[name]['uptime']={'bool':True,'float':1.0,'string':'558','null':None,'negative':-1}[fault]
            elif fault=='decrease':after[name]['uptime']=before[name]['uptime']-1
            elif fault=='device':after[name]['l3_device']='eth2.1899'
            elif fault=='address':after[name]['ipv4-address'][0]['address']='203.0.113.250'
            elif fault=='up':after[name]['up']=False
            elif fault=='extra-field':after[name]['unexpected']=True
            elif fault=='missing-wan':after.pop(name)
            else:after['foreign']=copy.deepcopy(after[name])
            self.assertTrue(before!=original or after!=current)
            with self.subTest(fault=fault),self.assertRaises(ValueError):ordinary_stable(before,after)

    def test_multi_all1000_and_mixed_unequal600_200_dhcp_plus200_direct_are_proven_separately(self):
        for variant, counts in [('multi', [500, 500]), ('mixed', [600, 200])]:
            with self.subTest(variant=variant):
                plan, state, caches, _ = complete_fixture(variant)
                proof = current_choices(plan, state, caches)
                self.assertEqual([r['clients'] for r in proof['instances'].values()], counts)
                self.assertEqual(proof['persistedDhcp'], sum(counts))
                self.assertEqual(proof['manualDirect'], 1000-sum(counts))
                self.assertEqual(proof['kernel']['wanCount'], 500)
                self.assertEqual(proof['kernel']['lanCount'], 1000)
                self.assertEqual(set(caches), set(state['assignments']))

    def test_last_client_sticky_wan_time_missing_foreign_held_and_bad_timestamp_are_terminal(self):
        plan, state, caches, _ = complete_fixture('mixed')
        name = 'rig_multi2'; mac = state['assignments'][name][-1]['mac']
        for fault in ('wan', 'time', 'missing', 'foreign', 'held', 'null', 'bool', 'float', 'zero', 'negative'):
            saved = json.loads(caches[name])
            if fault == 'wan': saved['sticky'][mac] = 'rm11'
            elif fault == 'time': saved['assignedAt'][mac] += 1
            elif fault == 'missing': del saved['sticky'][mac]
            elif fault == 'foreign': saved['assignedAt']['02:42:39:00:ff:ff'] = 1
            elif fault == 'held': saved['held'][mac] = {'wan': saved['sticky'][mac]}
            else: saved['assignedAt'][mac] = {'null':None, 'bool':True, 'float':1.0, 'zero':0, 'negative':-1}[fault]
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                current_choices(plan, state, {**caches, name:json.dumps(saved).encode()})

    def test_unread_duplicate_nonfinite_schema_and_wrong_instance_never_become_zero(self):
        plan, state, caches, _ = complete_fixture('multi'); name = 'rig_multi1'
        bad = [b'', b'null', b'{', b'{"schema":1,"schema":1}', b'{"schema":NaN}',
               json.dumps({**json.loads(caches[name]), 'schema':True}).encode(),
               json.dumps({**json.loads(caches[name]), 'held':[]}).encode()]
        for body in bad:
            with self.subTest(body=body[:30]), self.assertRaises(ValueError):
                current_choices(plan, state, {**caches, name:body})
        with self.assertRaises(ValueError): current_choices(plan, state, {'other':caches[name]})

    def test_dhcp_current_timestamp_is_mandatory_but_direct_bindings_need_no_synthetic_timestamp(self):
        plan,state,caches,_=complete_fixture('mixed')
        self.assertTrue(all('assignedAt' not in row for row in state['bindings'] if row['source']=='manual'))
        self.assertEqual(current_choices(plan,state,caches)['manualDirect'],200)
        for value in (None,True,0,-1,1.0):
            bad=copy.deepcopy(state);bad['assignments']['rig_multi2'][-1]['assignedAt']=value
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,'current choice/time'):
                current_choices(plan,bad,caches)

    def test_full_kernel_last_owned_rule_bad_route_and_direct_binding_fail_independent_oracle(self):
        plan, state, caches, _ = complete_fixture('mixed')
        client = state['clients'][-1]; owned = f'{client["pref"]}: from {client["ip"]} lookup {client["table"]}'
        for fault in ('missing-rule', 'duplicate-rule', 'wrong-route', 'direct'):
            changed = copy.deepcopy(state)
            if fault == 'missing-rule': changed['state']['rules'] = '\n'.join(r for r in changed['state']['rules'].splitlines() if r != owned)
            elif fault == 'duplicate-rule': changed['state']['rules'] += '\n'+owned
            elif fault == 'wrong-route': changed['state']['routes'] = changed['state']['routes'].replace('dev pppoe-rm11 table 10001', 'dev foreign0 table 10001')
            else: changed['bindings'][-1]['wan'] = 'rn0001' if client['wan'] != 'rn0001' else 'rn0002'
            self.assertNotEqual(changed, state)
            with self.subTest(fault=fault), self.assertRaises(ValueError): current_choices(plan, changed, caches)

    def test_only_valid_fractional_and_decreasing_rates_with_monotonic_age_can_change(self):
        plan, state, _, _ = complete_fixture('multi'); after = copy.deepcopy(state)
        for row in after['sessions']: row.update(rxBps=0.5, txBps=148, uptime=101)
        self.assertTrue(same_phase(plan, state, after)['complete'])
        for row in after['sessions']: row.update(rxBps=0, txBps=0)
        self.assertTrue(same_phase(plan, state, after)['complete'])

    def test_invalid_missing_telemetry_identity_generation_boot_and_foreign_scope_fail(self):
        plan, state, _, _ = complete_fixture('mixed')
        mutations = [('missing', lambda s:s['sessions'][-1].pop('rxBps')),
            ('null', lambda s:s['sessions'][-1].update(rxBps=None)),
            ('bool', lambda s:s['sessions'][-1].update(rxBps=True)),
            ('string', lambda s:s['sessions'][-1].update(txBps='0')),
            ('negative', lambda s:s['sessions'][-1].update(rxBps=-1)),
            ('nan', lambda s:s['sessions'][-1].update(rxBps=float('nan'))),
            ('inf', lambda s:s['sessions'][-1].update(txBps=float('inf'))),
            ('overflow', lambda s:s['sessions'][-1].update(rxBps=10**400)),
            ('age', lambda s:s['sessions'][-1].update(uptime=99)),
            ('MAC', lambda s:s['sessions'][-1].update(mac='02:aa:00:00:ff:ff')),
            ('boot', lambda s:s.update(boot='87654321-1234-1234-1234-123456789abc')),
            ('foreign-rule', lambda s:s['state'].update(rules=s['state']['rules']+'\n42000: from 192.0.2.2 lookup 62000')),
            ('foreign-route', lambda s:s['state'].update(routes=s['state']['routes'].replace('198.51.100.0/24','203.0.113.0/24'))),
            ('ifindex', lambda s:s['state'].update(links=s['state']['links'].replace('2: foreign0:', '3: foreign0:')))]
        for name, mutate in mutations:
            changed = copy.deepcopy(state); mutate(changed)
            with self.subTest(fault=name), self.assertRaises(ValueError): same_phase(plan, state, changed)

    def test_constructor_mode_and_guard_are_explicit_and_other_variants_stay_legacy(self):
        plan,state,caches,proofs=complete_fixture('multi')
        legacy=TopologyState(object(),plan,proofs)
        self.assertFalse(legacy.verify_sticky)
        with self.assertRaises(ValueError):legacy.check_sticky()
        with self.assertRaises(ValueError):TopologyState(object(),plan,proofs,verify_sticky=1)
        with self.assertRaises(ValueError):TopologyState(object(),plan,proofs,verify_sticky=True)
        with self.assertRaises(ValueError):TopologyState(object(),plan,proofs,sticky_guard=lambda label:None)
        over=TopologyState(object(),topology('over-support'),{})
        with self.assertRaises(ValueError):over.enable_sticky(lambda label:None)


class FixtureVM:
    def __init__(self, out, plan, state, caches):
        self.out, self.plan, self.state, self.caches = pathlib.Path(out), plan, state, caches
        self.ssh = ['fixture-ssh']; self.report = {}; self.commands = []; self.saved = 0
        self.config = ''.join(hashlib.sha256(path.encode()).hexdigest()+'  '+path+'\n' for path in CONFIG_PATHS).encode()
        self.before_command = lambda name: None
    def save(self): self.saved += 1
    def read(self, label, command):
        self.commands.append(('read', label, command))
        if command == 'cat /proc/sys/kernel/random/boot_id': return (self.state['boot']+'\n').encode()
        if command == 'date +%s': return b'1700000100\n'
        for lan in self.plan['lans']:
            if command == 'cat '+lan['leaseFile'] and lan['dhcpClients']:
                return ''.join(f'1700001000 {r["mac"]} {r["ip"]} host *\n' for r in self.state['assignments'][lan['instance']]).encode()
        key = {'ip -4 rule show':'rules', 'ip -4 route show table all':'routes',
               'ip -o link show':'links', 'cat /proc/net/vlan/config':'vlans'}.get(command)
        if key: return self.state['state'][key].encode()
        raise AssertionError(command)
    def call(self, label, obj, method='info', body=None):
        self.commands.append(('call', label, obj, method, body))
        if method == 'info': return copy.deepcopy(self.state['infos'][obj[3:]])
        if method == 'status': return copy.deepcopy(self.state['ordinary'][obj.split('.')[-1]])
        if method == 'capacity':
            value = dict(read=True, profile='router-500-wan-1000-lan-ip', scope='router', policy='warning', state='within')
            for key, count in [('wan',500), ('lan',1000)]:
                value[key] = dict(limit=count, configuredRead=True, activeRead=True,
                    configured=count, active=count, knownConfigured=count, knownActive=count)
            return dict(ok=True, support=value)
        if method == 'sessions': rows = self.state['sessions']; field = 'sessions'
        elif method == 'assignments': rows = self.state['assignments'][body['instance']]; field = 'assignments'
        elif method == 'bindings': rows = self.state['bindings']; field = 'bindings'
        else: raise AssertionError(method)
        offset, limit = body['offset'], body['limit']; chunk = rows[offset:offset+limit]
        return dict(**{field:copy.deepcopy(chunk)}, total=len(rows), offset=offset, limit=limit,
            filtered=len(rows) if field=='sessions' else True, filteredCount=len(rows),
            capped=offset+len(chunk)<len(rows), read=True, complete=True)
    def bounded(self, argv, *, timeout, stdout_cap, stderr_cap, record, on_record, out_dir, label):
        self.before_command(label); script = argv[-1]; self.commands.append(('bounded',label,script))
        self.assertions = (timeout, stdout_cap, stderr_cap)
        if script == CONFIG_READ: body = self.config
        elif script == 'cat /proc/sys/kernel/random/boot_id': body = (self.state['boot']+'\n').encode()
        else:
            name = script.split('/etc/bm/state/wanbind-')[-1].split('.json')[0]
            raw = self.caches[name]
            body = (hashlib.sha256(raw).hexdigest()+'  /etc/bm/state/wanbind-'+name+'.json\n').encode() if 'sha256sum' in script else raw
        record.update(exit=0, cleanup=dict(stopped=True, errors=[]))
        for key, value in [('stdout',body), ('stderr',b'')]:
            path = pathlib.Path(out_dir)/(label+'.'+key); path.write_bytes(value)
            record[key] = dict(path=str(path), bytes=len(value), sha256=hashlib.sha256(value).hexdigest(), truncated=False)
        on_record(record)
        return dict(stdout=body, stderr=b'', record=record)


@unittest.skipUnless(os.name == 'posix', 'mandatory POSIX source/fd artifact stamps; no Windows identity substitution')
class TopologyStickyReaderTests(unittest.TestCase):
    def run_reader(self, variant='mixed', fault=None, guard=None):
        plan, state, caches, proofs = complete_fixture(variant)
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        vm = FixtureVM(temporary.name, plan, state, caches)
        reader = TopologyState(vm, plan, proofs, verify_sticky=True, sticky_guard=guard or (lambda label:None))
        if fault: fault(vm, reader)
        return vm, reader

    def test_actual_paged_reader_current_ack_full_kernel_two_instance_cache_brackets_and_retained_pins(self):
        vm, reader = self.run_reader()
        with mock.patch('topology_sticky.bounded_command', vm.bounded):
            state = reader.read('candidate-before'); self.assertTrue(reader.check_sticky())
            with self.assertRaisesRegex(ValueError,'required state boundaries'):
                reader.check_sticky(('candidate-before','absent-after'))
        self.assertEqual(len(state['clients']),1000)
        row = reader.sticky_witnesses[0]
        self.assertTrue(row['complete']); self.assertEqual(row['proof']['persistedDhcp'],800)
        self.assertEqual(row['proof']['manualDirect'],200)
        self.assertEqual(set(row['cacheReads']),{'rig_multi1','rig_multi2'})
        self.assertNotEqual(row['openingState']['path'], row['closingState']['path'])
        self.assertEqual(json.loads((vm.out/'candidate-before-state.json').read_bytes()),state)
        self.assertTrue(any(c[0]=='call' and c[-1] and c[-1].get('offset')==500 for c in vm.commands))
        self.assertEqual(len(row['retainedPins']),16)

    def test_current_cache_lag_is_one_terminal_attempt_without_retry_or_repair(self):
        def lag(vm, reader):
            name='rig_multi2'; saved=json.loads(vm.caches[name]); mac=list(saved['assignedAt'])[-1]
            saved['assignedAt'][mac]-=1;vm.caches[name]=json.dumps(saved).encode()
        vm, reader=self.run_reader(fault=lag)
        with mock.patch('topology_sticky.bounded_command',vm.bounded), self.assertRaisesRegex(ValueError,'current choice/time'):
            reader.read('bad-cache')
        self.assertEqual(len(reader.sticky_witnesses),1); self.assertFalse(reader.sticky_witnesses[0]['complete'])
        self.assertFalse(any(c[0]=='bounded' and '-hash' in c[1] for c in vm.commands))

    def test_cache_read_error_stderr_pending_child_and_truncated_raw_refuse(self):
        for fault in ('error','stderr','pending','truncated'):
            vm,reader=self.run_reader()
            original=vm.bounded
            def transport(*args,**kwargs):
                if kwargs['label'].endswith('rig_multi2'):
                    if fault=='error':raise ValueError('unread cache transport')
                    raw=original(*args,**kwargs)
                    if fault=='stderr':raw['stderr']=b'remote read error'
                    if fault=='pending':kwargs['record']['cleanup']['stopped']=False
                    if fault=='truncated':kwargs['record']['stdout']['truncated']=True
                    return raw
                return original(*args,**kwargs)
            with self.subTest(fault=fault),mock.patch('topology_sticky.bounded_command',transport),self.assertRaises(ValueError):
                reader.read('unread-cache')
            self.assertFalse(reader.sticky_witnesses[0]['complete'])

    def test_full_kernel_failure_before_cache_read_is_not_waited_away(self):
        def bad(vm, reader):
            row=vm.state['clients'][-1]; wanted=f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}'
            vm.state['state']['rules']='\n'.join(r for r in vm.state['state']['rules'].splitlines() if r!=wanted)
        vm,reader=self.run_reader(fault=bad)
        with mock.patch('topology_sticky.bounded_command',vm.bounded), self.assertRaisesRegex(ValueError,'owned kernel rule'):
            reader.read('bad-kernel')
        self.assertFalse(any(c[0]=='bounded' and '/etc/bm/state/' in c[2] for c in vm.commands))

    def test_state_cache_state_detects_last_assignment_time_and_foreign_route_drift(self):
        for fault in ('time','route'):
            vm,reader=self.run_reader()
            def mutate(name):
                if name.endswith('rig_multi2'):
                    if fault=='time':vm.state['assignments']['rig_multi2'][-1]['assignedAt']+=1
                    else:vm.state['state']['routes']=vm.state['state']['routes'].replace('198.51.100.0/24','203.0.113.0/24')
            vm.before_command=mutate
            with self.subTest(fault=fault), mock.patch('topology_sticky.bounded_command',vm.bounded), self.assertRaises(ValueError):
                reader.read('changed-state')
            self.assertFalse(reader.sticky_witnesses[-1]['complete'])

    def test_closing_hash_boot_and_config_drift_refuse_complete_witness(self):
        for fault in ('hash','boot','config'):
            vm,reader=self.run_reader()
            def mutate(name):
                if fault=='hash' and name.endswith('rig_multi2-hash'):vm.caches['rig_multi2']+=b'\n'
                if fault=='boot' and name.endswith('boot-after'):vm.state['boot']='87654321-1234-1234-1234-123456789abc'
                if fault=='config' and name.endswith('config-after'):vm.config=b'changed\n'
            vm.before_command=mutate
            with self.subTest(fault=fault), mock.patch('topology_sticky.bounded_command',vm.bounded), self.assertRaises(ValueError):
                reader.read('closing-drift')
            self.assertFalse(reader.sticky_witnesses[-1]['complete'])

    def test_retained_cache_state_and_source_change_after_success_fail_final_completion(self):
        for fault in ('cache','state','source'):
            vm,reader=self.run_reader()
            with mock.patch('topology_sticky.bounded_command',vm.bounded):reader.read('success')
            if fault!='source':
                row=reader.sticky_witnesses[0]
                pin=row['cacheReads']['rig_multi2']['stdout'] if fault=='cache' else row['closingState']
                pathlib.Path(pin['path']).write_bytes(b'late drift\n')
                with self.subTest(fault=fault),self.assertRaises(ValueError):reader.check_sticky()
            else:
                with mock.patch('topology_sticky.source_hashes',return_value={'foreign':'source'}),self.assertRaisesRegex(ValueError,'source changed'):
                    reader.check_sticky()

    def test_live_guard_refusal_stops_before_cache_and_publication_error_preserves_primary(self):
        calls=[]
        def guard(label):
            calls.append(label)
            if label.endswith('-opening'):raise ValueError('lease/source drift')
        vm,reader=self.run_reader(guard=guard)
        saves=vm.save
        def save():
            if reader.sticky_witnesses and reader.sticky_witnesses[0].get('error'):raise OSError('disk full')
            saves()
        vm.save=save
        with mock.patch('topology_sticky.bounded_command',vm.bounded),self.assertRaisesRegex(ValueError,'lease/source drift'):
            reader.read('guarded')
        self.assertIn('disk full',reader.sticky_witnesses[0]['publicationError'])
        self.assertFalse(any(c[0]=='bounded' and '/etc/bm/state/' in c[2] for c in vm.commands))


if __name__ == '__main__': unittest.main()
