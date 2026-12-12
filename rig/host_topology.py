"""Owned VLAN/bridge preparation for the declared private scale topologies.

The caller holds the VM target lock. The optional namespace is for isolated
kernel tests; no route or interface on the production router is involved.
"""
import json
import pathlib
import re
import subprocess
from topology_phase_budget import command_timeout

from load_topology import topology


class HostTopology:
    def __init__(self, plan, directory, *, namespace=None):
        if plan != topology(plan.get('variant')):
            raise ValueError('exact declared topology required')
        if namespace is not None and not re.fullmatch(r'bmr-toptest-[0-9a-f]{8}', namespace):
            raise ValueError('only an isolated kernel test namespace is allowed')
        self.plan, self.directory = plan, pathlib.Path(directory)
        self.command = ['ip'] + (['-n', namespace] if namespace else [])
        self.path = self.directory/'host-topology.json'
        self.tag = 'bm-rig-topology:'+self.directory.name
        if len(self.tag) > 128 or not re.fullmatch(r'[A-Za-z0-9_:.-]+', self.tag):
            raise ValueError('invalid ownership tag')
        self.report = dict(schema=1, variant=plan['variant'], namespace=namespace,
                           prepared=False, restored=False, actions=[])

    def run(self, *args):
        return subprocess.run([*self.command, *args], check=True, capture_output=True, timeout=command_timeout(15)).stdout

    def save(self):
        temporary = self.path.with_suffix('.tmp')
        with temporary.open('w') as stream:
            json.dump(self.report, stream, indent=2); stream.write('\n')
            stream.flush()
            import os
            os.fsync(stream.fileno())
        temporary.replace(self.path)

    def links(self):
        return {row['ifname']: row for row in json.loads(self.run('-d', '-j', 'link', 'show'))}

    def addresses(self, name):
        rows = json.loads(self.run('-j', '-4', 'address', 'show', 'dev', name))
        return [(a['local'], a['prefixlen']) for row in rows for a in row.get('addr_info', [])]

    def parent(self, name):
        row = self.links().get(name)
        if row is None or row.get('linkinfo', {}).get('info_kind') != 'bridge' or self.addresses(name):
            raise ValueError('private parent is not an address-free bridge: '+name)
        if any(r.get('master') == name and not r['ifname'].startswith('bmr-') for r in self.links().values()):
            raise ValueError('private bridge contains an unrelated port')

    def create(self, name, kind, *args):
        if name in self.links():
            raise ValueError('refuse pre-existing topology interface: '+name)
        action = dict(kind='link', name=name, linkKind=kind, state='intent')
        self.report['actions'].append(action); self.save()
        self.run('link', 'add', 'name', name, *args, 'type', kind,
                 *(['id', name.rsplit('.', 1)[1]] if kind == 'vlan' else []))
        action.update(state='created', ifindex=self.links()[name]['ifindex']); self.save()
        self.run('link', 'set', name, 'alias', self.tag)
        if self.links()[name].get('ifalias') != self.tag:
            raise ValueError('kernel did not retain the ownership tag')
        self.run('link', 'set', name, 'up')

    def prepare(self):
        self.directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        self.save()
        self.parent('bmr-lan'); self.parent('bmr-wan')
        self.report['parents'] = {name:self.links()[name] for name in ['bmr-lan', 'bmr-wan']}
        for lan in self.plan['lans']:
            self.create(lan['bridge'], 'bridge')
            self.create(lan['hostVlan'], 'vlan', 'link', 'bmr-lan')
            self.run('link', 'set', lan['hostVlan'], 'master', lan['bridge'])
        for wan in self.plan['ordinaryWans']:
            name = wan['hostDevice']; links = self.links(); row = links.get(name, {})
            info = row.get('linkinfo', {})
            if (info.get('info_kind') != 'vlan' or info.get('info_data', {}).get('id') != int(name.rsplit('.',1)[1])
                    or row.get('link') != 'bmr-wan' or self.addresses(name)):
                raise ValueError('ordinary WAN peer VLAN differs: '+name)
            action = dict(kind='address', name=name, ifindex=row['ifindex'], address=wan['gateway'], prefix=wan['prefix'], state='intent')
            self.report['actions'].append(action); self.save()
            self.run('address', 'add', action['address']+'/'+str(action['prefix']), 'dev', name)
            action['state']='created'; self.save()
        self.report['prepared']=True; self.save()
        return self.report

    def restore(self):
        # Walk only journaled objects in reverse. A foreign object, extra port,
        # address or process is an inspection condition, never a deletion target.
        for action in reversed(self.report['actions']):
            if action['state'] == 'restored': continue
            row = self.links().get(action['name'])
            if row is None:
                if action['kind'] != 'link' or action['state'] != 'intent':
                    raise ValueError('owned object disappeared before cleanup')
            elif action['kind'] == 'link':
                if (row.get('ifalias') != self.tag or row.get('linkinfo', {}).get('info_kind') != action['linkKind']
                        or action.get('ifindex', row['ifindex']) != row['ifindex'] or self.addresses(action['name'])):
                    raise ValueError('owned topology link changed: '+json.dumps(dict(expected=action, actual=row,
                                                                                   addresses=self.addresses(action['name']))))
                if any(r.get('master') == action['name'] for r in self.links().values()):
                    raise ValueError('topology bridge still has ports; clean owned client leaves first')
                self.run('link', 'delete', 'dev', action['name'])
            else:
                expected = [(action['address'], action['prefix'])]
                addresses = self.addresses(action['name'])
                if row['ifindex'] != action['ifindex'] or addresses not in [expected, []]:
                    raise ValueError('ordinary WAN peer changed before cleanup')
                if addresses:
                    self.run('address', 'delete', action['address']+'/'+str(action['prefix']), 'dev', action['name'])
            action['state']='restored'; self.save()
        self.report['restored']=True; self.save()
        return self.report
